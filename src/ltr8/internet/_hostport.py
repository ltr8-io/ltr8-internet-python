"""A host and an optional port: ``host [":" port]``, an IPv6 address in brackets."""

from ipaddress import IPv6Address
from typing import Any, cast, final

from ._address import address_text, is_plain_address
from ._errors import (
    Constraint,
    Fail,
    HostPortConstraintError,
    HostPortReason,
    HostPortSyntaxError,
    HostReason,
    HostSyntaxError,
    constraint_of,
    message_of,
)
from ._frozen import Frozen, Parser, flag, no_subclass, whole
from ._name import Host, HostName, _host_of, host_text
from ._scan_mailbox import scan_host_port
from ._text import WHOLE, part, span

_LARGEST = 65535


def _check_port(name: str, given: object) -> int | None:
    value = whole(name, given)
    if value is not None and not 0 <= value <= _LARGEST:
        raise ValueError(f"{name} is outside 0 to 65535")
    return value


@final
class HostPort(Frozen):
    """
    A host and an optional port. It is immutable and hashable. ``str`` writes the host, with an
    IPv6 address in brackets, and ``:port`` where there is a port.

    Attributes:
        host: A ``HostName``, ``IPv4Address`` or ``IPv6Address``.
        port: 0 to 65535, or None.
    """

    __slots__ = ("_host", "_port")

    _host: Host
    _port: int | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(self, host: Host, port: int | None = None) -> None:
        if not (isinstance(host, HostName) or is_plain_address(host)):
            raise TypeError(f"a host is wanted, not a {type(host).__name__}")
        if isinstance(host, IPv6Address):
            address_text(host)
        object.__setattr__(self, "_host", host)
        object.__setattr__(self, "_port", _check_port("port", port))

    @property
    def host(self) -> Host:
        """The host."""
        return self._host

    @property
    def port(self) -> int | None:
        """The port, or None."""
        return self._port

    @classmethod
    def parse(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> "HostPort":
        """
        Reads a host and an optional port. An empty port is no port.

        Raises:
            HostPortSyntaxError: if the text is none.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        return _DEFAULT.parse(text, pos, endpos)

    @classmethod
    def try_parse(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> "HostPort | None":
        """As ``parse``, with None in place of a refusal."""
        return _DEFAULT.try_parse(text, pos, endpos)

    @classmethod
    def is_valid(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
        """Whether ``parse`` reads the text, or the part of it."""
        return _DEFAULT.is_valid(text, pos, endpos)

    def __str__(self) -> str:
        host = host_text(self._host)
        if isinstance(self._host, IPv6Address):
            host = f"[{host}]"
        return host if self._port is None else f"{host}:{self._port}"

    def __repr__(self) -> str:
        return f"HostPort({self._host!r}, {self._port!r})"

    def __eq__(self, other: object) -> bool:
        if type(other) is not HostPort:
            return NotImplemented
        return (self._host, self._port) == (other._host, other._port)

    def __hash__(self) -> int:
        return hash((HostPort, self._host, self._port))

    def __reduce__(self) -> tuple[Any, ...]:
        return HostPort, (self._host, self._port)


@final
class HostPortParser(Parser[HostPort]):
    """
    Reads a host and port as ``HostPort.parse`` does, with options, judged in this order after the
    grammar: ``allow_idn``, ``allow_no_port``, ``min_port`` and ``max_port``.

    Raises:
        TypeError: if an option is of the wrong type.
        ValueError: if a port bound is outside 0 to 65535, or ``min_port`` is above ``max_port``.
    """

    __slots__ = ("_idn", "_largest", "_least", "_no_port")

    _idn: bool
    _no_port: bool
    _least: int | None
    _largest: int | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        allow_idn: bool | None = None,
        allow_no_port: bool | None = None,
        min_port: int | None = None,
        max_port: int | None = None,
    ) -> None:
        least = _check_port("min_port", min_port)
        largest = _check_port("max_port", max_port)
        if least is not None and largest is not None and least > largest:
            raise ValueError("min_port is above max_port")
        object.__setattr__(self, "_idn", flag("allow_idn", allow_idn, True))
        object.__setattr__(self, "_no_port", flag("allow_no_port", allow_no_port, True))
        object.__setattr__(self, "_least", least)
        object.__setattr__(self, "_largest", largest)

    @property
    def allow_idn(self) -> bool:
        """Whether a name with an A-label or a U-label is admitted."""
        return self._idn

    @property
    def allow_no_port(self) -> bool:
        """Whether a text with no port is admitted."""
        return self._no_port

    @property
    def min_port(self) -> int | None:
        """The least port admitted, or None."""
        return self._least

    @property
    def max_port(self) -> int | None:
        """The greatest port admitted, or None."""
        return self._largest

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> HostPort:
        """
        As ``HostPort.parse`` reads, held to the options.

        Raises:
            HostPortSyntaxError: if the text is none.
            HostPortConstraintError: if it is one that an option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        start, end = span(text, pos, endpos)
        found = scan_host_port(part(text, start, end))
        if isinstance(found, Fail):
            raise _refusal(found, start)
        value = HostPort(_host_of(found.host), found.port)
        broken = self.violation(value)
        if broken is not None:
            raise constraint_of(HostPortConstraintError, broken)
        return value

    def violation(self, host_port: HostPort, /) -> Constraint | None:
        """
        The first option that the value breaks, or None.

        Raises:
            TypeError: if the argument is no ``HostPort``.
        """
        if not isinstance(host_port, HostPort):
            raise TypeError(f"a HostPort is wanted, not a {type(host_port).__name__}")
        host, port = host_port.host, host_port.port
        if not self._idn and isinstance(host, HostName) and host.ascii != host.unicode:
            return "ALLOW_IDN"
        if port is None:
            return None if self._no_port else "ALLOW_NO_PORT"
        if self._least is not None and port < self._least:
            return "MIN_PORT"
        if self._largest is not None and port > self._largest:
            return "MAX_PORT"
        return None

    def _key(self) -> tuple[Any, ...]:
        return (self._idn, self._no_port, self._least, self._largest)

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if not self._idn:
            given["allow_idn"] = False
        if not self._no_port:
            given["allow_no_port"] = False
        if self._least is not None:
            given["min_port"] = self._least
        if self._largest is not None:
            given["max_port"] = self._largest
        return given


def _refusal(fail: Fail, base: int) -> HostPortSyntaxError:
    at = None if fail.index is None else fail.index + base
    reason = cast(HostPortReason, fail.reason)
    error = HostPortSyntaxError(message_of(HostPortSyntaxError, reason, at), reason, at)
    if fail.cause is not None:
        inner = None if at is None else at
        inner_reason = cast(HostReason, fail.cause)
        cause = HostSyntaxError(
            message_of(HostSyntaxError, inner_reason, inner), inner_reason, inner
        )
        error.__cause__ = cause
    return error


_DEFAULT = HostPortParser()
