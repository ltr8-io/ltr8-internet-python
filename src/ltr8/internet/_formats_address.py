"""
The formats of an EUI, an address and a network: each reads its text to the host's value or to
the numbers a caller's value function is handed, and writes them, under one set of options.
"""

from collections.abc import Callable, Iterable
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from types import MappingProxyType
from typing import Any, ClassVar, Literal, Protocol, final

from ._address import (
    SCOPE,
    Net,
    as_networks,
    bits_of,
    given_networks,
    is_plain_address,
    is_within,
    networks_option,
    overlaps,
    packed4,
    packed6,
    prefix_of,
    text6,
)
from ._errors import (
    AddressConstraintError,
    AddressReason,
    AddressSyntaxError,
    Constraint,
    EuiReason,
    EuiSyntaxError,
    Fail,
    InternetTextReason,
    NetworkConstraintError,
    NetworkReason,
    NetworkSyntaxError,
)
from ._format import (
    END,
    BoundFault,
    ConstraintFault,
    Format,
    Found,
    HostBitsFault,
    figure,
    library,
    made,
    refusals,
    set_fields,
)
from ._frozen import no_subclass, whole
from ._octets import Octets, byte_view, is_octets
from ._scan_address import IPV4_WIDTH, IPV6_WIDTH, scan_eui, scan_ipv4, scan_ipv6, scan_network

EuiWidth = Literal["eui48", "eui64"]
_OCTETS = MappingProxyType({"eui48": 6, "eui64": 8})


def _eui_text(octets: bytes) -> str:
    return "-".join(f"{octet:02X}" for octet in octets)


def _dotted(number: int) -> str:
    return ".".join(str(octet) for octet in number.to_bytes(4, "big"))


def _bits(name: str, given: object, width: int) -> int:
    number = figure(name, given)
    if not 0 <= number < 1 << width:
        raise ValueError(f"{name} is outside 0 to 2^{width} - 1")
    return number


@final
class EuiFormat(Format):
    """
    Reads an EUI-48 or an EUI-64 as RFC 9542 section 1.1 writes it, and writes one: six or eight
    octets of two hexadecimal digits in either case, separated by ``-`` throughout or, the
    library's choice, by ``:`` throughout. It writes two upper-case digits an octet, separated by
    ``-``, whatever the spelling read.

    A read takes a ``str`` and ``pos`` and ``endpos``, as ``re.Pattern.match`` takes them, to read
    a part of a larger one. ``read`` answers the octets, ``read_int`` their number, ``read_value``
    what the caller's value function makes of the number, and ``read_str`` the text as given. A
    refused read raises what the format's ``read_refusal`` answers; a read whose name begins
    ``try_`` answers None in its place, and ``is_valid`` a ``bool``, and neither calls a refusal.

    It is immutable, holds nothing of a read, and may be shared between threads as freely as its
    refusals may; the library's may. Two formats are equal where their options and their refusals
    are.

    Args:
        width: ``'eui48'``, six octets, or ``'eui64'``, eight.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if ``width`` is no ``str``, or a refusal lacks a method it must have.
        ValueError: if ``width`` is neither of the two.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: the method answers the exception, and the format raises it.
        It is called by position, only where a read refuses, and is handed the very text the read
        was given, the range read, the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "EuiFormat",
            reason: EuiReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no EUI of the format's width."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value.
        """

        def syntax(
            self, text: str, fmt: "EuiFormat", reason: EuiReason, index: int, /
        ) -> Exception:
            """The text to write as given is no EUI of the format's width."""
            ...

        def unwritable(self, fmt: "EuiFormat", reason: InternetTextReason, /) -> Exception:
            """The value is of another width than the format's: ``'EUI_WIDTH'``."""
            ...

    STANDARD: ClassVar["EuiFormat"]
    """The format of no option: an EUI-48, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: an ``EuiSyntaxError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: an ``EuiSyntaxError``, or an ``InternetTextError``."""

    __slots__ = ("_count", "_read_refusal", "_width", "_write_refusal")

    _width: EuiWidth
    _count: int

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        width: EuiWidth = "eui48",
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        if not isinstance(width, str):
            raise TypeError(f"width must be a str, not {type(width).__name__}")
        # A plain str, made before it is judged: a subclass's ``__eq__`` and ``__hash__`` may say
        # what they like, and are never asked.
        named = str.__str__(width)
        if named not in _OCTETS:
            raise ValueError("width is neither 'eui48' nor 'eui64'")
        reading, writing = refusals(
            EuiFormat, read_refusal, write_refusal, ("syntax",), ("syntax", "unwritable")
        )
        set_fields(
            self,
            _width=named,
            _count=_OCTETS[named],
            _read_refusal=reading,
            _write_refusal=writing,
        )

    @property
    def width(self) -> EuiWidth:
        """``'eui48'`` or ``'eui64'``."""
        return self._width

    def _scan(self, piece: str) -> Found:
        return scan_eui(piece, self._count)

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bytes:
        """
        The octets of the EUI that the text, or the range of it, is.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default an
                ``EuiSyntaxError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return self._read(text, pos, endpos)  # type: ignore[no-any-return]

    def try_read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bytes | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        return self._try(text, pos, endpos)  # type: ignore[no-any-return]

    def read_int(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> int:
        """The EUI as one number, its first octet the most significant, where ``read`` reads it."""
        return int.from_bytes(self._read(text, pos, endpos), "big")

    def try_read_int(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> int | None:
        """As ``read_int``, with None in place of a refusal."""
        found = self._try(text, pos, endpos)
        return None if found is None else int.from_bytes(found, "big")

    def read_value[T](
        self, text: str | Octets, value: Callable[[int], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the EUI's number, as ``read_int`` answers it, called once and only
        for a text read.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        return made(value(int.from_bytes(self._read(text, pos, endpos), "big")))

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[int], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else made(value(int.from_bytes(found, "big")))

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    def _octets_of(self, octets: object) -> bytes | None:
        if not is_octets(octets):
            raise TypeError(f"the octets must be bytes, not {type(octets).__name__}")
        # The octets are read through their buffer, one view of bytes counted by ``nbytes``, and
        # never by a subclass's ``__len__``, ``__iter__``, ``__getitem__`` or ``hex``. The view is
        # taken as a read takes it, so that a view of wider items or of no one run is refused.
        view = byte_view(octets)  # type: ignore[arg-type]
        try:
            return view.tobytes() if view.nbytes == self._count else None
        finally:
            view.release()

    def _number_of(self, bits: object) -> bytes | None:
        number = figure("bits", bits)
        if not 0 <= number < 1 << (8 * self._count):
            return None
        return number.to_bytes(self._count, "big")

    def write(self, octets: bytes | bytearray | memoryview, /) -> str:
        """
        The text of the octets: two upper-case hexadecimal digits an octet, separated by ``-``.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'EUI_WIDTH'``, where the octets are not of the
                format's width.
            TypeError: if ``octets`` is no ``bytes``, ``bytearray`` or ``memoryview``, or is a
                ``memoryview`` of items wider than a byte or of no one run, as a read refuses it.
        """
        held = self._octets_of(octets)
        if held is None:
            raise self._unwritable("EUI_WIDTH")
        return _eui_text(held)

    def is_writable(self, octets: bytes | bytearray | memoryview, /) -> bool:
        """
        Whether ``write`` writes the octets: whether they are of the format's width.

        Raises:
            TypeError: where ``write`` raises one.
        """
        return self._octets_of(octets) is not None

    def write_int(self, bits: int, /) -> str:
        """
        The text of the EUI that ``bits`` is, as ``read_int`` answers it.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'EUI_WIDTH'``, where ``bits`` is outside 0 to
                2^48 - 1 for an EUI-48, or 2^64 - 1 for an EUI-64.
            TypeError: if ``bits`` is no ``int``, which a ``bool`` is not.
        """
        held = self._number_of(bits)
        if held is None:
            raise self._unwritable("EUI_WIDTH")
        return _eui_text(held)

    def is_writable_int(self, bits: int, /) -> bool:
        """Whether ``write_int`` writes the number."""
        return self._number_of(bits) is not None

    def write_value(self, bits: int, /) -> str:
        """The text of the number a value function is handed: what ``write_int`` writes."""
        return self.write_int(bits)

    def is_writable_value(self, bits: int, /) -> bool:
        """Whether ``write_value`` writes the number."""
        return self.is_writable_int(bits)

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text: its ``syntax``, handed the text, the reason and the index.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _key(self) -> tuple[object, ...]:
        return (self._width, self._read_refusal, self._write_refusal)

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {} if self._width == "eui48" else {"width": self._width}
        return given | self._refusals_given()


class _Address(Format):
    """What the two formats of an address share: the networks an address is held to."""

    __slots__ = ()

    _within: tuple[Net, ...] | None
    _excluding: tuple[Net, ...] | None
    _width: ClassVar[int]

    def _set_networks(self, within: object, excluding: object, given: tuple[Any, Any]) -> None:
        held, left = networks_option("within", "excluding", within, excluding, self._width)
        set_fields(
            self, _within=held, _excluding=left, _read_refusal=given[0], _write_refusal=given[1]
        )

    def _judged(self, found: bytes | Fail) -> Found:
        if isinstance(found, Fail):
            return found
        number = int.from_bytes(found, "big")
        width = self._width
        if self._within is not None and not is_within(number, width, self._within, width):
            return ConstraintFault("WITHIN")
        if self._excluding is not None and is_within(number, width, self._excluding, width):
            return ConstraintFault("EXCLUDING")
        return number

    def _key(self) -> tuple[object, ...]:
        return (self._within, self._excluding, self._read_refusal, self._write_refusal)

    # The reads, which the two formats name with their own types.

    def _read_value(
        self, text: str | Octets, value: Callable[[int], Any], pos: int, endpos: int
    ) -> Any:
        return made(value(self._read(text, pos, endpos)))

    def _try_read_value(
        self, text: str | Octets, value: Callable[[int], Any], pos: int, endpos: int
    ) -> Any:
        found = self._try(text, pos, endpos)
        return None if found is None else made(value(found))


@final
class Ipv4AddressFormat(_Address):
    """
    Reads an IPv4 address as RFC 3986 section 3.2.2 writes it, four decimal octets with no leading
    zero separated by points and nothing else, and writes one, under one set of options. The host
    reads loosely, so the library reads the text itself and makes the host's ``IPv4Address`` of
    the octets.

    A read takes a ``str`` and ``pos`` and ``endpos``, as ``re.Pattern.match`` takes them.
    ``read`` answers an ``IPv4Address``, ``read_value`` what the caller's value function makes of
    its 32 bits, and ``read_str`` the text as given. A refused read raises what the format's
    ``read_refusal`` answers; a read whose name begins ``try_`` answers None in its place, and
    ``is_valid`` a ``bool``, and neither calls a refusal.

    A network of an option is a ``str`` as ``parse_ipv4_network`` reads, an ``IPv4Interface`` or an
    ``IPv4Network``. ``within`` admits an address inside one of its networks, and ``excluding``
    an address inside none of its. A list is any iterable but a ``str``, and an ``excluding`` that
    is empty excludes nothing: it is no option. The format is immutable, and two formats are equal
    where their networks, whatever the order given, and their refusals are.

    Args:
        within: The networks that an address must be inside one of, or None.
        excluding: The networks that an address must be inside none of, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if an option is no iterable of networks, or a refusal lacks a method.
        ValueError: if ``within`` is empty, or a network is of the other family or is no network.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv4AddressFormat",
            reason: AddressReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no IPv4 address."""
            ...

        def constraint(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv4AddressFormat",
            constraint: Constraint,
            /,
        ) -> Exception:
            """The address is one that ``'WITHIN'`` or ``'EXCLUDING'`` refuses."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value: the caller's own, or the
        text the write would have answered.
        """

        def syntax(
            self, text: str, fmt: "Ipv4AddressFormat", reason: AddressReason, index: int, /
        ) -> Exception:
            """The text to write as given is no IPv4 address."""
            ...

        def constraint(
            self, text: str, fmt: "Ipv4AddressFormat", constraint: Constraint, /
        ) -> Exception:
            """The address is one that an option refuses."""
            ...

    STANDARD: ClassVar["Ipv4AddressFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: an ``AddressSyntaxError`` or an
    ``AddressConstraintError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text."""

    __slots__ = ("_excluding", "_read_refusal", "_within", "_write_refusal")

    _width = IPV4_WIDTH

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        within: Iterable[Any] | None = None,
        excluding: Iterable[Any] | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        given = refusals(
            Ipv4AddressFormat,
            read_refusal,
            write_refusal,
            ("syntax", "constraint"),
            ("syntax", "constraint"),
        )
        self._set_networks(within, excluding, given)

    @property
    def within(self) -> tuple[IPv4Network, ...] | None:
        """The networks of ``within`` as held, sorted and without repeats, or None."""
        return as_networks(self._within, IPv4Network, IPV4_WIDTH)

    @property
    def excluding(self) -> tuple[IPv4Network, ...] | None:
        """The networks of ``excluding`` as held, sorted and without repeats, or None."""
        return as_networks(self._excluding, IPv4Network, IPV4_WIDTH)

    def _scan(self, piece: str) -> Found:
        return self._judged(scan_ipv4(piece, 0, len(piece)))

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> IPv4Address:
        """
        The address that the text, or the range of it, is, held to the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default an
                ``AddressSyntaxError`` or an ``AddressConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return IPv4Address(self._read(text, pos, endpos))

    def try_read(
        self, text: str | Octets, /, pos: int = 0, endpos: int = END
    ) -> IPv4Address | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else IPv4Address(found)

    def read_value[T](
        self, text: str | Octets, value: Callable[[int], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the address's 32 bits, an ``int``, called once and only for a
        text read and admitted by the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        return self._read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[int], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        return self._try_read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(address: object) -> str:
        if not isinstance(address, IPv4Address) or not is_plain_address(address):
            raise TypeError(f"an IPv4Address is wanted, not a {type(address).__name__}")
        return ".".join(str(octet) for octet in packed4(address))

    def write(self, address: IPv4Address, /) -> str:
        """
        The dotted quad of the address, which this format reads back to an equal address.

        Raises:
            Exception: what the format's ``write_refusal`` answers, by default an
                ``AddressConstraintError``, where an option refuses the address.
            TypeError: if ``address`` is no ``IPv4Address``, or is an ``IPv4Interface``.
        """
        return self._written(self._text_of(address))

    def is_writable(self, address: IPv4Address, /) -> bool:
        """Whether ``write`` writes the address. A wrong type raises."""
        return self._is_written(self._text_of(address))

    def write_value(self, bits: int, /) -> str:
        """
        The dotted quad of the address of 32 bits that a value function is handed.

        Raises:
            Exception: what the format's ``write_refusal`` answers.
            TypeError: if ``bits`` is no ``int``, which a ``bool`` is not.
            ValueError: if ``bits`` is outside 0 to 2^32 - 1, and so no address.
        """
        return self._written(_dotted(_bits("bits", bits, IPV4_WIDTH)))

    def is_writable_value(self, bits: int, /) -> bool:
        """Whether ``write_value`` writes the bits; a wrong type and a figure out of range raise."""
        return self._is_written(_dotted(_bits("bits", bits, IPV4_WIDTH)))

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text: its ``syntax`` or its ``constraint``, handed the text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _given(self) -> dict[str, Any]:
        return given_networks(self.within, self.excluding) | self._refusals_given()


@final
class Ipv6AddressFormat(_Address):
    """
    Reads an IPv6 address as RFC 4291 section 2.2 writes it, and writes one as RFC 5952 section 4
    does, under one set of options. Eight groups of one to four hexadecimal digits in either case,
    ``::`` once for one group or more of zeros, and a dotted quad in the last 32 bits are read; a
    zone identifier is refused, though the host's type takes one. It writes lower case with no
    leading zero in a group, the longest run of two groups or more of zeros compressed, the first
    where two are as long, and the last 32 bits as a dotted quad under ``::ffff:0:0/96`` alone.

    It reads and writes as ``Ipv4AddressFormat`` does, with ``IPv6Address``, 128 bits for a value
    function, and networks of IPv6. An IPv4-mapped address is inside no network of IPv4.

    Args:
        within: The networks that an address must be inside one of, or None.
        excluding: The networks that an address must be inside none of, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if an option is no iterable of networks, or a refusal lacks a method.
        ValueError: if ``within`` is empty, or a network is of the other family, is no network or
            has a zone identifier.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv6AddressFormat",
            reason: AddressReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no IPv6 address."""
            ...

        def constraint(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv6AddressFormat",
            constraint: Constraint,
            /,
        ) -> Exception:
            """The address is one that ``'WITHIN'`` or ``'EXCLUDING'`` refuses."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value.
        """

        def syntax(
            self, text: str, fmt: "Ipv6AddressFormat", reason: AddressReason, index: int, /
        ) -> Exception:
            """The text to write as given is no IPv6 address."""
            ...

        def constraint(
            self, text: str, fmt: "Ipv6AddressFormat", constraint: Constraint, /
        ) -> Exception:
            """The address is one that an option refuses."""
            ...

        def unwritable(self, fmt: "Ipv6AddressFormat", reason: InternetTextReason, /) -> Exception:
            """The address has a zone identifier, which no text of the form holds:
            ``'SCOPED_ADDRESS'``."""
            ...

    STANDARD: ClassVar["Ipv6AddressFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: an ``AddressSyntaxError`` or an
    ``AddressConstraintError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text, and an
    ``InternetTextError`` for an address with a zone identifier."""

    __slots__ = ("_excluding", "_read_refusal", "_within", "_write_refusal")

    _width = IPV6_WIDTH

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        within: Iterable[Any] | None = None,
        excluding: Iterable[Any] | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        given = refusals(
            Ipv6AddressFormat,
            read_refusal,
            write_refusal,
            ("syntax", "constraint"),
            ("syntax", "constraint", "unwritable"),
        )
        self._set_networks(within, excluding, given)

    @property
    def within(self) -> tuple[IPv6Network, ...] | None:
        """The networks of ``within`` as held, sorted and without repeats, or None."""
        return as_networks(self._within, IPv6Network, IPV6_WIDTH)

    @property
    def excluding(self) -> tuple[IPv6Network, ...] | None:
        """The networks of ``excluding`` as held, sorted and without repeats, or None."""
        return as_networks(self._excluding, IPv6Network, IPV6_WIDTH)

    def _scan(self, piece: str) -> Found:
        return self._judged(scan_ipv6(piece, 0, len(piece)))

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> IPv6Address:
        """
        The address that the text, or the range of it, is, held to the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default an
                ``AddressSyntaxError`` or an ``AddressConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return IPv6Address(self._read(text, pos, endpos))

    def try_read(
        self, text: str | Octets, /, pos: int = 0, endpos: int = END
    ) -> IPv6Address | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else IPv6Address(found)

    def read_value[T](
        self, text: str | Octets, value: Callable[[int], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the address's 128 bits, an ``int``, called once and only for a
        text read and admitted by the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        return self._read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[int], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        return self._try_read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(address: object) -> str | None:
        """RFC 5952's text of the address, or None where it has a zone identifier."""
        if not isinstance(address, IPv6Address) or not is_plain_address(address):
            raise TypeError(f"an IPv6Address is wanted, not a {type(address).__name__}")
        if SCOPE(address) is not None:
            return None
        return text6(packed6(address))

    def write(self, address: IPv6Address, /) -> str:
        """
        RFC 5952's text of the address, which this format reads back to an equal address.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'SCOPED_ADDRESS'``, for an address with a zone
                identifier; and its ``constraint``, by default an ``AddressConstraintError``.
            TypeError: if ``address`` is no ``IPv6Address``, or is an ``IPv6Interface``.
        """
        written = self._text_of(address)
        if written is None:
            raise self._unwritable("SCOPED_ADDRESS")
        return self._written(written)

    def is_writable(self, address: IPv6Address, /) -> bool:
        """Whether ``write`` writes the address. A wrong type raises."""
        written = self._text_of(address)
        return written is not None and self._is_written(written)

    def write_value(self, bits: int, /) -> str:
        """
        RFC 5952's text of the address of 128 bits that a value function is handed.

        Raises:
            Exception: what the format's ``write_refusal`` answers.
            TypeError: if ``bits`` is no ``int``, which a ``bool`` is not.
            ValueError: if ``bits`` is outside 0 to 2^128 - 1, and so no address.
        """
        return self._written(text6(_bits("bits", bits, IPV6_WIDTH).to_bytes(16, "big")))

    def is_writable_value(self, bits: int, /) -> bool:
        """Whether ``write_value`` writes the bits; a wrong type and a figure out of range raise."""
        return self._is_written(text6(_bits("bits", bits, IPV6_WIDTH).to_bytes(16, "big")))

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text: its ``syntax`` or its ``constraint``, handed the text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _given(self) -> dict[str, Any]:
        return given_networks(self.within, self.excluding) | self._refusals_given()


class _Network(Format):
    """What the two formats of a network share: its prefix bounds, its networks and its rule."""

    __slots__ = ()

    _min: int | None
    _max: int | None
    _within: tuple[Net, ...] | None
    _excluding: tuple[Net, ...] | None
    _width: ClassVar[int]

    def _set_options(
        self, least: object, most: object, within: object, excluding: object, given: tuple[Any, Any]
    ) -> None:
        width = self._width
        low = whole("min_prefix", least)
        high = whole("max_prefix", most)
        for name, bound in (("min_prefix", low), ("max_prefix", high)):
            if bound is not None and not 0 <= bound <= width:
                raise ValueError(f"{name} is outside 0 to {width}")
        if low is not None and high is not None and low > high:
            raise ValueError("min_prefix is above max_prefix")
        held, left = networks_option("within", "excluding", within, excluding, width)
        set_fields(
            self,
            _min=low,
            _max=high,
            _within=held,
            _excluding=left,
            _read_refusal=given[0],
            _write_refusal=given[1],
        )

    @property
    def min_prefix(self) -> int | None:
        """The least prefix length admitted, or None."""
        return self._min

    @property
    def max_prefix(self) -> int | None:
        """The greatest prefix length admitted, or None."""
        return self._max

    def _scan(self, piece: str) -> Found:
        width = self._width
        found = scan_network(piece, width)
        if isinstance(found, Fail):
            return found
        octets, length = found
        number = int.from_bytes(octets, "big")
        # The rule first, and then the options, in the order they are named.
        if number & ((1 << (width - length)) - 1):
            return HostBitsFault(length)
        if self._min is not None and length < self._min:
            return BoundFault("MIN_PREFIX", length, self._min)
        if self._max is not None and length > self._max:
            return BoundFault("MAX_PREFIX", length, self._max)
        if self._within is not None and not is_within(number, length, self._within, width):
            return ConstraintFault("WITHIN")
        if self._excluding is not None and overlaps(number, length, self._excluding, width):
            return ConstraintFault("EXCLUDING")
        return number, length

    def _parts(self, bits: object, prefix_length: object) -> tuple[int, int] | None:
        """The parts to write, or None where the prefix length is outside 0 to the width."""
        number = _bits("bits", bits, self._width)
        length = figure("prefix_length", prefix_length)
        if not 0 <= length <= self._width:
            return None
        return number, length

    def _read_value(
        self, text: str | Octets, value: Callable[[int, int], Any], pos: int, endpos: int
    ) -> Any:
        return made(value(*self._read(text, pos, endpos)))

    def _try_read_value(
        self, text: str | Octets, value: Callable[[int, int], Any], pos: int, endpos: int
    ) -> Any:
        found = self._try(text, pos, endpos)
        return None if found is None else made(value(*found))

    def _key(self) -> tuple[object, ...]:
        return (
            self._min,
            self._max,
            self._within,
            self._excluding,
            self._read_refusal,
            self._write_refusal,
        )

    def _prefixes_given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._min is not None:
            given["min_prefix"] = self._min
        if self._max is not None:
            given["max_prefix"] = self._max
        return given


@final
class Ipv4NetworkFormat(_Network):
    """
    Reads an IPv4 network as RFC 4632 writes it, an address, ``/``, and a prefix length of one to
    three digits with no leading zero, at most 32, and writes one, under one set of options. It
    holds every network to a rule that no option sets: no bit past its prefix is set, so that the
    value is an ``IPv4Network``. ``parse_ipv4_network`` reads a network with its host bits.

    A network is judged in this order, and refused for the first that refuses it: the rule, at
    ``host_bits``; ``min_prefix`` and ``max_prefix``, at ``bound``; and ``within``, which admits a
    subnet of one of its networks, and ``excluding``, which admits a network that overlaps none of
    its, at ``constraint``. A read takes a ``str`` and ``pos`` and ``endpos``, as
    ``re.Pattern.match`` takes them. ``read`` answers an ``IPv4Network``, ``read_value`` what the
    caller's value function makes of its 32 bits and its prefix length, and ``read_str`` the text
    as given.

    Args:
        min_prefix: The least prefix length admitted, 0 to 32, or None.
        max_prefix: The greatest prefix length admitted, 0 to 32, or None.
        within: The networks that a network must be a subnet of one of, or None.
        excluding: The networks that a network must overlap none of, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if a length is no ``int``, a list no iterable of networks, or a refusal lacks
            a method.
        ValueError: if a length is outside 0 to 32, ``min_prefix`` is above ``max_prefix``,
            ``within`` is empty, or a network is of the other family or is no network.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv4NetworkFormat",
            reason: NetworkReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no IPv4 network."""
            ...

        def host_bits(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv4NetworkFormat",
            prefix_length: int,
            /,
        ) -> Exception:
            """The network has a bit set past its prefix, of ``prefix_length`` bits."""
            ...

        def bound(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv4NetworkFormat",
            constraint: Constraint,
            prefix_length: int,
            bound: int,
            /,
        ) -> Exception:
            """The prefix length is past ``'MIN_PREFIX'`` or ``'MAX_PREFIX'``, of ``bound``."""
            ...

        def constraint(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv4NetworkFormat",
            constraint: Constraint,
            /,
        ) -> Exception:
            """The network is one that ``'WITHIN'`` or ``'EXCLUDING'`` refuses."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value: the caller's own, or the
        text the write would have answered.
        """

        def syntax(
            self, text: str, fmt: "Ipv4NetworkFormat", reason: NetworkReason, index: int, /
        ) -> Exception:
            """The text to write as given is no IPv4 network."""
            ...

        def host_bits(
            self, text: str, fmt: "Ipv4NetworkFormat", prefix_length: int, /
        ) -> Exception:
            """The network has a bit set past its prefix."""
            ...

        def bound(
            self,
            text: str,
            fmt: "Ipv4NetworkFormat",
            constraint: Constraint,
            prefix_length: int,
            bound: int,
            /,
        ) -> Exception:
            """The prefix length is past a bound."""
            ...

        def constraint(
            self, text: str, fmt: "Ipv4NetworkFormat", constraint: Constraint, /
        ) -> Exception:
            """The network is one that ``within`` or ``excluding`` refuses."""
            ...

        def unwritable(self, fmt: "Ipv4NetworkFormat", reason: InternetTextReason, /) -> Exception:
            """The prefix length given is outside 0 to 32: ``'PREFIX_LENGTH'``."""
            ...

    STANDARD: ClassVar["Ipv4NetworkFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``NetworkSyntaxError`` or a
    ``NetworkConstraintError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text, and an
    ``InternetTextError`` for a prefix length outside the family's width."""

    __slots__ = ("_excluding", "_max", "_min", "_read_refusal", "_within", "_write_refusal")

    _width = IPV4_WIDTH

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        min_prefix: int | None = None,
        max_prefix: int | None = None,
        within: Iterable[Any] | None = None,
        excluding: Iterable[Any] | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        given = refusals(
            Ipv4NetworkFormat,
            read_refusal,
            write_refusal,
            ("syntax", "host_bits", "bound", "constraint"),
            ("syntax", "host_bits", "bound", "constraint", "unwritable"),
        )
        self._set_options(min_prefix, max_prefix, within, excluding, given)

    @property
    def within(self) -> tuple[IPv4Network, ...] | None:
        """The networks of ``within`` as held, sorted and without repeats, or None."""
        return as_networks(self._within, IPv4Network, IPV4_WIDTH)

    @property
    def excluding(self) -> tuple[IPv4Network, ...] | None:
        """The networks of ``excluding`` as held, sorted and without repeats, or None."""
        return as_networks(self._excluding, IPv4Network, IPV4_WIDTH)

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> IPv4Network:
        """
        The network that the text, or the range of it, is, held to the rule and the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``NetworkSyntaxError`` or a ``NetworkConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return IPv4Network(self._read(text, pos, endpos))

    def try_read(
        self, text: str | Octets, /, pos: int = 0, endpos: int = END
    ) -> IPv4Network | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else IPv4Network(found)

    def read_value[T](
        self, text: str | Octets, value: Callable[[int, int], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the network's 32 bits and its prefix length, each an ``int``,
        called once and only for a text read and admitted.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        return self._read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[int, int], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        return self._try_read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(network: object) -> str:
        if not isinstance(network, IPv4Network):
            raise TypeError(f"an IPv4Network is wanted, not a {type(network).__name__}")
        address = bits_of(network.network_address, IPV4_WIDTH)
        return f"{_dotted(address)}/{prefix_of(network, IPV4_WIDTH)}"

    def write(self, network: IPv4Network, /) -> str:
        """
        The network's text, the dotted quad, ``/`` and the prefix length, which this format reads
        back to an equal network.

        Raises:
            Exception: what the format's ``write_refusal`` answers where an option refuses the
                network: its ``bound`` or its ``constraint``.
            TypeError: if ``network`` is no ``IPv4Network``.
        """
        return self._written(self._text_of(network))

    def is_writable(self, network: IPv4Network, /) -> bool:
        """Whether ``write`` writes the network. A wrong type raises."""
        return self._is_written(self._text_of(network))

    def write_value(self, bits: int, prefix_length: int, /) -> str:
        """
        The text of the network that a value function is handed: 32 bits and a prefix length.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'PREFIX_LENGTH'``, where the prefix length is
                outside 0 to 32; its ``host_bits`` where a bit is set past the prefix; and its
                ``bound`` and its ``constraint``.
            TypeError: if a part is no ``int``, which a ``bool`` is not.
            ValueError: if ``bits`` is outside 0 to 2^32 - 1, and so no address.
        """
        parts = self._parts(bits, prefix_length)
        if parts is None:
            raise self._unwritable("PREFIX_LENGTH")
        return self._written(f"{_dotted(parts[0])}/{parts[1]}")

    def is_writable_value(self, bits: int, prefix_length: int, /) -> bool:
        """Whether ``write_value`` writes the parts; a wrong type and bits out of range raise."""
        parts = self._parts(bits, prefix_length)
        return parts is not None and self._is_written(f"{_dotted(parts[0])}/{parts[1]}")

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text, handed the text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _given(self) -> dict[str, Any]:
        networks = given_networks(self.within, self.excluding)
        return self._prefixes_given() | networks | self._refusals_given()


@final
class Ipv6NetworkFormat(_Network):
    """
    Reads an IPv6 network as RFC 4291 section 2.3 writes it, and writes one, held to the rule and
    the options that ``Ipv4NetworkFormat`` holds an IPv4 network to, with prefix lengths 0 to 128.
    The value is an ``IPv6Network``, and a value function is handed its 128 bits. It writes the
    address as ``Ipv6AddressFormat`` does.

    Args:
        min_prefix: The least prefix length admitted, 0 to 128, or None.
        max_prefix: The greatest prefix length admitted, 0 to 128, or None.
        within: The networks that a network must be a subnet of one of, or None.
        excluding: The networks that a network must overlap none of, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if a length is no ``int``, a list no iterable of networks, or a refusal lacks
            a method.
        ValueError: if a length is outside 0 to 128, ``min_prefix`` is above ``max_prefix``,
            ``within`` is empty, or a network is of the other family, is no network or has a zone
            identifier.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv6NetworkFormat",
            reason: NetworkReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no IPv6 network."""
            ...

        def host_bits(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv6NetworkFormat",
            prefix_length: int,
            /,
        ) -> Exception:
            """The network has a bit set past its prefix, of ``prefix_length`` bits."""
            ...

        def bound(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv6NetworkFormat",
            constraint: Constraint,
            prefix_length: int,
            bound: int,
            /,
        ) -> Exception:
            """The prefix length is past ``'MIN_PREFIX'`` or ``'MAX_PREFIX'``, of ``bound``."""
            ...

        def constraint(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "Ipv6NetworkFormat",
            constraint: Constraint,
            /,
        ) -> Exception:
            """The network is one that ``'WITHIN'`` or ``'EXCLUDING'`` refuses."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value.
        """

        def syntax(
            self, text: str, fmt: "Ipv6NetworkFormat", reason: NetworkReason, index: int, /
        ) -> Exception:
            """The text to write as given is no IPv6 network."""
            ...

        def host_bits(
            self, text: str, fmt: "Ipv6NetworkFormat", prefix_length: int, /
        ) -> Exception:
            """The network has a bit set past its prefix."""
            ...

        def bound(
            self,
            text: str,
            fmt: "Ipv6NetworkFormat",
            constraint: Constraint,
            prefix_length: int,
            bound: int,
            /,
        ) -> Exception:
            """The prefix length is past a bound."""
            ...

        def constraint(
            self, text: str, fmt: "Ipv6NetworkFormat", constraint: Constraint, /
        ) -> Exception:
            """The network is one that ``within`` or ``excluding`` refuses."""
            ...

        def unwritable(self, fmt: "Ipv6NetworkFormat", reason: InternetTextReason, /) -> Exception:
            """The network's address has a zone identifier, ``'SCOPED_ADDRESS'``, or the prefix
            length given is outside 0 to 128, ``'PREFIX_LENGTH'``."""
            ...

    STANDARD: ClassVar["Ipv6NetworkFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``NetworkSyntaxError`` or a
    ``NetworkConstraintError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text, and an
    ``InternetTextError`` for a value that no text spells."""

    __slots__ = ("_excluding", "_max", "_min", "_read_refusal", "_within", "_write_refusal")

    _width = IPV6_WIDTH

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        min_prefix: int | None = None,
        max_prefix: int | None = None,
        within: Iterable[Any] | None = None,
        excluding: Iterable[Any] | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        given = refusals(
            Ipv6NetworkFormat,
            read_refusal,
            write_refusal,
            ("syntax", "host_bits", "bound", "constraint"),
            ("syntax", "host_bits", "bound", "constraint", "unwritable"),
        )
        self._set_options(min_prefix, max_prefix, within, excluding, given)

    @property
    def within(self) -> tuple[IPv6Network, ...] | None:
        """The networks of ``within`` as held, sorted and without repeats, or None."""
        return as_networks(self._within, IPv6Network, IPV6_WIDTH)

    @property
    def excluding(self) -> tuple[IPv6Network, ...] | None:
        """The networks of ``excluding`` as held, sorted and without repeats, or None."""
        return as_networks(self._excluding, IPv6Network, IPV6_WIDTH)

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> IPv6Network:
        """
        The network that the text, or the range of it, is, held to the rule and the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``NetworkSyntaxError`` or a ``NetworkConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return IPv6Network(self._read(text, pos, endpos))

    def try_read(
        self, text: str | Octets, /, pos: int = 0, endpos: int = END
    ) -> IPv6Network | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else IPv6Network(found)

    def read_value[T](
        self, text: str | Octets, value: Callable[[int, int], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the network's 128 bits and its prefix length, each an ``int``,
        called once and only for a text read and admitted.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        return self._read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[int, int], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        return self._try_read_value(text, value, pos, endpos)  # type: ignore[no-any-return]

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(network: object) -> str | None:
        if not isinstance(network, IPv6Network):
            raise TypeError(f"an IPv6Network is wanted, not a {type(network).__name__}")
        address = network.network_address
        if SCOPE(address) is not None:
            return None
        return f"{text6(packed6(address))}/{prefix_of(network, IPV6_WIDTH)}"

    def write(self, network: IPv6Network, /) -> str:
        """
        The network's text, RFC 5952's text of its address, ``/`` and the prefix length, which
        this format reads back to an equal network.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'SCOPED_ADDRESS'``, for a network whose address has
                a zone identifier; and its ``bound`` and its ``constraint``.
            TypeError: if ``network`` is no ``IPv6Network``.
        """
        written = self._text_of(network)
        if written is None:
            raise self._unwritable("SCOPED_ADDRESS")
        return self._written(written)

    def is_writable(self, network: IPv6Network, /) -> bool:
        """Whether ``write`` writes the network. A wrong type raises."""
        written = self._text_of(network)
        return written is not None and self._is_written(written)

    def write_value(self, bits: int, prefix_length: int, /) -> str:
        """
        The text of the network that a value function is handed: 128 bits and a prefix length.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'PREFIX_LENGTH'``, where the prefix length is
                outside 0 to 128; its ``host_bits``, its ``bound`` and its ``constraint``.
            TypeError: if a part is no ``int``, which a ``bool`` is not.
            ValueError: if ``bits`` is outside 0 to 2^128 - 1, and so no address.
        """
        parts = self._parts(bits, prefix_length)
        if parts is None:
            raise self._unwritable("PREFIX_LENGTH")
        return self._written(f"{text6(parts[0].to_bytes(16, 'big'))}/{parts[1]}")

    def is_writable_value(self, bits: int, prefix_length: int, /) -> bool:
        """Whether ``write_value`` writes the parts; a wrong type and bits out of range raise."""
        parts = self._parts(bits, prefix_length)
        return parts is not None and self._is_written(
            f"{text6(parts[0].to_bytes(16, 'big'))}/{parts[1]}"
        )

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text, handed the text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _given(self) -> dict[str, Any]:
        networks = given_networks(self.within, self.excluding)
        return self._prefixes_given() | networks | self._refusals_given()


library(EuiFormat, EuiSyntaxError, None)
library(Ipv4AddressFormat, AddressSyntaxError, AddressConstraintError)
library(Ipv6AddressFormat, AddressSyntaxError, AddressConstraintError)
library(Ipv4NetworkFormat, NetworkSyntaxError, NetworkConstraintError)
library(Ipv6NetworkFormat, NetworkSyntaxError, NetworkConstraintError)
EuiFormat.STANDARD = EuiFormat()
Ipv4AddressFormat.STANDARD = Ipv4AddressFormat()
Ipv6AddressFormat.STANDARD = Ipv6AddressFormat()
Ipv4NetworkFormat.STANDARD = Ipv4NetworkFormat()
Ipv6NetworkFormat.STANDARD = Ipv6NetworkFormat()
