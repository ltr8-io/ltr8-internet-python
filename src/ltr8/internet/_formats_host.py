"""
The formats of a host name, a host, and a host and port: each reads its text to the library's
value, the host's address, or what the caller's value functions make of the parts, and writes it,
under one set of options.
"""

from collections.abc import Callable
from ipaddress import IPv4Address, IPv6Address
from typing import Any, ClassVar, Protocol, cast, final, get_args

from ._address import address_text, is_plain_address, scope_of
from ._errors import (
    Constraint,
    Fail,
    HostPortConstraintError,
    HostPortReason,
    HostPortSyntaxError,
    HostReason,
    HostSyntaxError,
    InternetTextReason,
)
from ._format import (
    END,
    BoundFault,
    Format,
    Found,
    LibraryReadRefusal,
    LibraryWriteRefusal,
    flag,
    library,
    made,
    refusals,
    set_fields,
)
from ._frozen import no_subclass, real
from ._hostport import HostPort, check_port, host_port_error
from ._name import Host, HostName, host_of
from ._octets import Octets
from ._scan_address import IPV4_WIDTH
from ._scan_mailbox import HostAndPort, scan_host_port
from ._scan_name import Name, scan_host, scan_host_name


@final
class HostNameFormat(Format):
    """
    Reads a host name, and writes one, under one set of options: labels separated by ``.``, each
    an LDH label, an A-label or a U-label, judged by RFC 1123 and IDNA2008 (RFC 5890 to 5893) over
    the host's Unicode, with ASCII's letters alone folded to lower case. A name is written as its
    U-labels.

    A read takes a ``str`` and ``pos`` and ``endpos``, as ``re.Pattern.match`` takes them.
    ``read`` answers a ``HostName``, ``read_value`` what the caller's value function makes of the
    name's ``ascii`` and ``unicode``, and ``read_str`` the text as given. A refused read raises
    what the format's ``read_refusal`` answers; a read whose name begins ``try_`` answers None in
    its place, and ``is_valid`` a ``bool``, and neither calls a refusal. The format is immutable,
    and two formats are equal where their options and their refusals are.

    Args:
        refuse_idn: Whether a name with a label that begins ``xn--``, in any case, or holds a
            character beyond ASCII is refused, for ``'INTERNATIONALIZED_LABEL'`` at the label's
            start. It is not where the option is None, ``False`` or not given.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if ``refuse_idn`` is neither a ``bool`` nor None, or a refusal lacks a method
            it must have.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text, and is
        None for ``'NAME_TOO_LONG'``.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "HostNameFormat",
            reason: HostReason,
            index: int | None,
            /,
        ) -> Exception:
            """The range is no host name, or is one that ``refuse_idn`` refuses."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value.
        """

        def syntax(
            self, text: str, fmt: "HostNameFormat", reason: HostReason, index: int | None, /
        ) -> Exception:
            """
            The text to write as given is no host name, or the name is one that ``refuse_idn``
            refuses. A write of a name is handed its U-labels, the text it would have written,
            and the index the read of them gives.
            """
            ...

    STANDARD: ClassVar["HostNameFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``HostSyntaxError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text."""

    __slots__ = ("_idn", "_read_refusal", "_write_refusal")

    _idn: bool

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        refuse_idn: bool | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        idn = flag("refuse_idn", refuse_idn)
        reading, writing = refusals(
            HostNameFormat, read_refusal, write_refusal, ("syntax",), ("syntax",)
        )
        set_fields(self, _idn=idn, _read_refusal=reading, _write_refusal=writing)

    @property
    def refuse_idn(self) -> bool:
        """Whether a name with an A-label or a U-label is refused."""
        return self._idn

    def _scan(self, piece: str) -> Found:
        return scan_host_name(piece, 0, len(piece), refuse_idn=self._idn)

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> HostName:
        """
        The host name that the text, or the range of it, is, held to the option.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``HostSyntaxError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return HostName._make(self._read(text, pos, endpos))

    def try_read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> HostName | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else HostName._make(found)

    def read_value[T](
        self, text: str | Octets, value: Callable[[str, str], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the name, handed by position its ``ascii``, each label an A-label,
        and its ``unicode``, each a U-label, both lower case. It is called once and only for a
        text read and admitted.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        found = self._read(text, pos, endpos)
        return made(value(found.ascii, found.unicode))

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[str, str], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else made(value(found.ascii, found.unicode))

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
    def _text_of(name: object) -> str:
        if not real(name, HostName):
            raise TypeError(f"a HostName is wanted, not a {type(name).__name__}")
        return name.unicode

    def write(self, name: HostName, /) -> str:
        """
        The name as its U-labels, lower case, which this format reads back to an equal name.

        Raises:
            Exception: what the format's ``write_refusal`` answers, by default a
                ``HostSyntaxError`` of ``'INTERNATIONALIZED_LABEL'`` at the label's start in the
                U-labels, as their read gives, where ``refuse_idn`` refuses the name, whatever
                spelling it was read from.
            TypeError: if ``name`` is no ``HostName``.
        """
        return self._written(self._text_of(name))

    def is_writable(self, name: HostName, /) -> bool:
        """Whether ``write`` writes the name. A wrong type raises."""
        return self._is_written(self._text_of(name))

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it: an A-label is written as
        an A-label, and a letter in upper case as it is.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text, handed the text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _key(self) -> tuple[object, ...]:
        return (self._idn, self._read_refusal, self._write_refusal)

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {"refuse_idn": True} if self._idn else {}
        return given | self._refusals_given()


def _host_value[T](
    found: Name | bytes,
    name: Callable[..., T],
    ipv4: Callable[..., T],
    ipv6: Callable[..., T],
    *port: int | None,
) -> T:
    if isinstance(found, Name):
        return made(name(found.ascii, found.unicode, *port))
    number = int.from_bytes(found, "big")
    return made(ipv4(number, *port) if len(found) == IPV4_WIDTH // 8 else ipv6(number, *port))


def _host_text(host: object) -> str | None:
    """A host's text, an IPv6 address unbracketed, or None where it has a zone identifier."""
    if real(host, HostName):
        return host.unicode
    if not is_plain_address(host):
        raise TypeError(f"a host is wanted, not a {type(host).__name__}")
    if real(host, IPv6Address) and scope_of(host) is not None:
        return None
    if real(host, IPv4Address) or real(host, IPv6Address):
        return address_text(host)
    raise AssertionError("a plain address is of one of the two families")


@final
class HostFormat(Format):
    """
    Reads a host, and writes one: an IPv6 address, bracketed or bare, where the text begins ``[``
    or holds ``:``; an IPv4 address; and otherwise a host name, as ``HostNameFormat.STANDARD``
    reads one. Digits and points that are no IPv4 address are refused, and so is a zone
    identifier. A host is written as its name's U-labels or its address's text, unbracketed. It
    has no option.

    ``read`` answers a ``Host``, a ``HostName``, an ``IPv4Address`` or an ``IPv6Address``,
    ``read_value`` what one of three value functions makes of the parts, and ``read_str`` the text
    as given.

    Args:
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if a refusal lacks a method it must have.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: the method answers the exception, and the format raises it,
        called by position and only where a read refuses. It is handed the very text the read was
        given, the range read, and the format, then why. An index is into the text, and is None
        for ``'NAME_TOO_LONG'``.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "HostFormat",
            reason: HostReason,
            index: int | None,
            /,
        ) -> Exception:
            """The range is no host."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value.
        """

        def syntax(
            self, text: str, fmt: "HostFormat", reason: HostReason, index: int | None, /
        ) -> Exception:
            """The text to write as given is no host."""
            ...

        def unwritable(self, fmt: "HostFormat", reason: InternetTextReason, /) -> Exception:
            """The host is an IPv6 address with a zone identifier: ``'SCOPED_ADDRESS'``."""
            ...

    STANDARD: ClassVar["HostFormat"]
    """The format, of the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``HostSyntaxError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: a ``HostSyntaxError``, or an ``InternetTextError``."""

    __slots__ = ("_read_refusal", "_write_refusal")

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        reading, writing = refusals(
            HostFormat, read_refusal, write_refusal, ("syntax",), ("syntax", "unwritable")
        )
        set_fields(self, _read_refusal=reading, _write_refusal=writing)

    def _scan(self, piece: str) -> Found:
        return scan_host(piece, 0, len(piece))

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> Host:
        """
        The host that the text, or the range of it, is.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``HostSyntaxError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return host_of(self._read(text, pos, endpos))

    def try_read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> Host | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else host_of(found)

    def read_value[T](
        self,
        text: str | Octets,
        name: Callable[[str, str], T],
        ipv4: Callable[[int], T],
        ipv6: Callable[[int], T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T:
        """
        What one of three value functions makes of the host, called once and only for a text
        read: ``name`` is handed a name's ``ascii`` and ``unicode``, ``ipv4`` an IPv4 address's 32
        bits, and ``ipv6`` an IPv6 address's 128 bits.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if the function called answers None, the text is no ``str`` or a position
                no ``int``.
        """
        return _host_value(self._read(text, pos, endpos), name, ipv4, ipv6)

    def try_read_value[T](
        self,
        text: str | Octets,
        name: Callable[[str, str], T],
        ipv4: Callable[[int], T],
        ipv6: Callable[[int], T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else _host_value(found, name, ipv4, ipv6)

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

    def write(self, host: Host, /) -> str:
        """
        The host's text, a name's U-labels or an address's, unbracketed, which this format reads
        back to an equal host.

        Raises:
            Exception: what the format's ``write_refusal`` answers: its ``unwritable``, by default
                an ``InternetTextError`` of ``'SCOPED_ADDRESS'``, for an IPv6 address with a zone
                identifier.
            TypeError: if ``host`` is no host, or is an interface.
        """
        written = _host_text(host)
        if written is None:
            raise self._unwritable("SCOPED_ADDRESS")
        return self._written(written)

    def is_writable(self, host: Host, /) -> bool:
        """Whether ``write`` writes the host. A wrong type raises."""
        written = _host_text(host)
        return written is not None and self._is_written(written)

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

    def _key(self) -> tuple[object, ...]:
        return (self._read_refusal, self._write_refusal)

    def _given(self) -> dict[str, Any]:
        return self._refusals_given()


@final
class HostPortFormat(Format):
    """
    Reads a host and an optional port, ``host [":" port]``, and writes one, under one set of
    options. The delimiters are found first: a text beginning ``[`` has the host to the first
    ``]``, and any other to the first ``:``. Then the host is read as ``HostFormat`` reads it, so
    that an IPv6 address is bracketed alone; then the port, digits alone, 0 to 65535, leading
    zeros read as the number. An empty port is no port. It is written as the host's text, an IPv6
    address in brackets, then ``:`` and the port in decimal where there is one.

    ``refuse_idn`` and ``refuse_no_port`` narrow the grammar, and are refused at ``syntax``, each
    in its place: the host is read as a name under ``refuse_idn``, whose
    ``'INTERNATIONALIZED_LABEL'`` is ``'HOST'`` at the label's start, and then, under
    ``refuse_no_port``, a text with no ``:`` after the host, or nothing after it, is
    ``'MISSING_PORT'`` at the text's length, before the port's characters. Then ``min_port`` and
    ``max_port`` are judged, at ``bound``; a port bound admits a text with no port. ``read``
    answers a ``HostPort``, ``read_value`` what one of three value functions makes of the parts,
    and ``read_str`` the text as given.

    Args:
        refuse_idn: Whether a host name with a label that begins ``xn--``, in any case, or holds
            a character beyond ASCII is refused. It is not where the option is None, ``False``
            or not given.
        refuse_no_port: Whether a text with no port is refused. It is not where the option is
            None, ``False`` or not given.
        min_port: The least port admitted, 0 to 65535, or None.
        max_port: The greatest port admitted, 0 to 65535, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if an option is of the wrong type, or a refusal lacks a method it must have.
        ValueError: if a port bound is outside 0 to 65535, or ``min_port`` is above ``max_port``.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text, and is
        None for ``'HOST_TOO_LONG'``.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "HostPortFormat",
            reason: HostPortReason,
            index: int | None,
            host: HostReason | None,
            /,
        ) -> Exception:
            """
            The range is no host and port, or one that ``refuse_idn`` or ``refuse_no_port``
            refuses. ``host`` is the reason of the host's own refusal, read under the format's
            ``refuse_idn``, for ``'HOST'`` and for ``'HOST_TOO_LONG'``, whose host's reason is
            ``'NAME_TOO_LONG'``; it is None for every other reason. The index of ``'HOST'`` is
            the place of the host's fault.
            """
            ...

        def bound(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "HostPortFormat",
            constraint: Constraint,
            port: int,
            bound: int,
            /,
        ) -> Exception:
            """The port is past ``'MIN_PORT'`` or ``'MAX_PORT'``, of ``bound``."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value.
        """

        def syntax(
            self,
            text: str,
            fmt: "HostPortFormat",
            reason: HostPortReason,
            index: int | None,
            host: HostReason | None,
            /,
        ) -> Exception:
            """
            The text to write as given is no host and port, or the host and port is one that
            ``refuse_idn`` or ``refuse_no_port`` refuses. A write of a ``HostPort`` is handed the
            text it would have written, and the index and the host's reason the read of that
            text gives, as ``ReadRefusal.syntax`` is.
            """
            ...

        def bound(
            self, text: str, fmt: "HostPortFormat", constraint: Constraint, port: int, bound: int, /
        ) -> Exception:
            """The port is past a bound."""
            ...

    STANDARD: ClassVar["HostPortFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``HostPortSyntaxError``, whose ``__cause__`` is the
    host's own ``HostSyntaxError``, of the host's reason it is handed, where the host was refused,
    or a ``HostPortConstraintError``, holding nothing of the text. Its ``syntax`` called with a
    host's reason that does not fit the reason raises a ``ValueError``, or a ``TypeError`` where
    it is neither a ``str`` nor None."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text."""

    __slots__ = ("_idn", "_largest", "_least", "_no_port", "_read_refusal", "_write_refusal")

    _hands_host: ClassVar[bool] = True

    _idn: bool
    _no_port: bool
    _least: int | None
    _largest: int | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        refuse_idn: bool | None = None,
        refuse_no_port: bool | None = None,
        min_port: int | None = None,
        max_port: int | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        idn = flag("refuse_idn", refuse_idn)
        no_port = flag("refuse_no_port", refuse_no_port)
        least = check_port("min_port", min_port)
        largest = check_port("max_port", max_port)
        if least is not None and largest is not None and least > largest:
            raise ValueError("min_port is above max_port")
        reading, writing = refusals(
            HostPortFormat,
            read_refusal,
            write_refusal,
            ("syntax", "bound"),
            ("syntax", "bound"),
        )
        set_fields(
            self,
            _idn=idn,
            _no_port=no_port,
            _least=least,
            _largest=largest,
            _read_refusal=reading,
            _write_refusal=writing,
        )

    @property
    def refuse_idn(self) -> bool:
        """Whether a host name with an A-label or a U-label is refused."""
        return self._idn

    @property
    def refuse_no_port(self) -> bool:
        """Whether a text with no port is refused."""
        return self._no_port

    @property
    def min_port(self) -> int | None:
        """The least port admitted, or None."""
        return self._least

    @property
    def max_port(self) -> int | None:
        """The greatest port admitted, or None."""
        return self._largest

    def _scan(self, piece: str) -> Found:
        found = scan_host_port(piece, refuse_idn=self._idn, refuse_no_port=self._no_port)
        if isinstance(found, Fail):
            return found
        port = found.port
        if port is None:
            return found
        if self._least is not None and port < self._least:
            return BoundFault("MIN_PORT", port, self._least)
        if self._largest is not None and port > self._largest:
            return BoundFault("MAX_PORT", port, self._largest)
        return found

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> HostPort:
        """
        The host and port that the text, or the range of it, is, held to the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``HostPortSyntaxError`` or a ``HostPortConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        found: HostAndPort = self._read(text, pos, endpos)
        return HostPort(host_of(found.host), found.port)

    def try_read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> HostPort | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else HostPort(host_of(found.host), found.port)

    def read_value[T](
        self,
        text: str | Octets,
        name: Callable[[str, str, int | None], T],
        ipv4: Callable[[int, int | None], T],
        ipv6: Callable[[int, int | None], T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T:
        """
        What one of three value functions makes of the host and port, as ``HostFormat`` hands a
        host, each also handed the port, or None where there is none. It is called once and only
        for a text read and admitted.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if the function called answers None, the text is no ``str`` or a position
                no ``int``.
        """
        found: HostAndPort = self._read(text, pos, endpos)
        return _host_value(found.host, name, ipv4, ipv6, found.port)

    def try_read_value[T](
        self,
        text: str | Octets,
        name: Callable[[str, str, int | None], T],
        ipv4: Callable[[int, int | None], T],
        ipv6: Callable[[int, int | None], T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else _host_value(found.host, name, ipv4, ipv6, found.port)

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
    def _text_of(host_port: object) -> str:
        if not real(host_port, HostPort):
            raise TypeError(f"a HostPort is wanted, not a {type(host_port).__name__}")
        return str(host_port)

    def write(self, host_port: HostPort, /) -> str:
        """
        The text of the host and port, which this format reads back to an equal one.

        Raises:
            Exception: what the format's ``write_refusal`` answers where an option refuses the
                value: its ``syntax``, of ``'HOST'`` under ``refuse_idn`` and then
                ``'MISSING_PORT'`` under ``refuse_no_port``, each handed the text it would have
                written and the index the read of that text gives, and then its ``bound``, handed
                the text.
            TypeError: if ``host_port`` is no ``HostPort``.
        """
        return self._written(self._text_of(host_port))

    def is_writable(self, host_port: HostPort, /) -> bool:
        """Whether ``write`` writes the host and port. A wrong type raises."""
        return self._is_written(self._text_of(host_port))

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

    def _key(self) -> tuple[object, ...]:
        return (
            self._idn,
            self._no_port,
            self._least,
            self._largest,
            self._read_refusal,
            self._write_refusal,
        )

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._idn:
            given["refuse_idn"] = True
        if self._no_port:
            given["refuse_no_port"] = True
        if self._least is not None:
            given["min_port"] = self._least
        if self._largest is not None:
            given["max_port"] = self._largest
        return given | self._refusals_given()


_NAMED = frozenset(get_args(HostReason)) - {"NAME_TOO_LONG"}


def _host_of(reason: object, host: object) -> HostReason | None:
    """
    The host's reason handed with ``reason``, where it fits: a reason of the host's other than
    ``'NAME_TOO_LONG'`` for ``'HOST'``, ``'NAME_TOO_LONG'`` for ``'HOST_TOO_LONG'``, and None for
    every other reason. A caller who hands the library's refusal one that does not fit is
    refused, so that no refusal is made with a wrong cause or none.
    """
    if host is not None and type(host) is not str:
        raise TypeError("the host's reason is a str or None")
    if reason == "HOST":
        fits = host in _NAMED
    elif reason == "HOST_TOO_LONG":
        fits = host == "NAME_TOO_LONG"
    else:
        fits = host is None
    if not fits:
        raise ValueError(
            "the host's reason does not fit: one of the host's for HOST, NAME_TOO_LONG for "
            "HOST_TOO_LONG, and None for every other reason"
        )
    return cast("HostReason | None", host)


class _HostPortReadRefusal(LibraryReadRefusal):
    """
    The library's refusal of a host and port, whose refusal of the host, of the host's reason it
    is handed, is its cause.
    """

    __slots__ = ()

    def syntax(  # type: ignore[override]
        self,
        text: object,
        pos: int,
        endpos: int,
        fmt: object,
        reason: Any,
        index: Any,
        host: object,
        /,
    ) -> Exception:
        return host_port_error(reason, index, _host_of(reason, host))


class _HostPortWriteRefusal(LibraryWriteRefusal):
    """The library's refusal of a write of a host and port: what its read's raises."""

    __slots__ = ()

    def syntax(  # type: ignore[override]
        self, text: Any, fmt: object, reason: Any, index: Any, host: object, /
    ) -> Exception:
        return self._read.syntax(text, 0, END, fmt, reason, index, host)  # type: ignore[call-arg]


library(HostNameFormat, HostSyntaxError, None)
library(HostFormat, HostSyntaxError, None)
library(
    HostPortFormat,
    HostPortSyntaxError,
    HostPortConstraintError,
    _HostPortReadRefusal("HostPortFormat", HostPortSyntaxError, HostPortConstraintError),
    _HostPortWriteRefusal,
)
HostNameFormat.STANDARD = HostNameFormat()
HostFormat.STANDARD = HostFormat()
HostPortFormat.STANDARD = HostPortFormat()
