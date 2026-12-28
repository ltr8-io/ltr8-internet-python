"""A host and an optional port: ``host [":" port]``, an IPv6 address in brackets."""

from ipaddress import IPv6Address
from typing import Any, cast, final

from ._address import address_text, is_plain_address
from ._errors import (
    HostPortReason,
    HostPortSyntaxError,
    HostReason,
    HostSyntaxError,
    message_of,
)
from ._frozen import Frozen, no_subclass, real, whole
from ._name import Host, HostName, host_text

_LARGEST = 65535


def check_port(name: str, given: object) -> int | None:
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
        if not (real(host, HostName) or is_plain_address(host)):
            raise TypeError(f"a host is wanted, not a {type(host).__name__}")
        if not real(host, HostName):
            # An address is judged as its text is written: a zone, bits out of range or a value
            # that holds none are refused here, and not when the host and port is written.
            address_text(host)  # type: ignore[arg-type]
        object.__setattr__(self, "_host", host)
        object.__setattr__(self, "_port", check_port("port", port))

    @property
    def host(self) -> Host:
        """The host."""
        return self._host

    @property
    def port(self) -> int | None:
        """The port, or None."""
        return self._port

    def __str__(self) -> str:
        host = host_text(self._host)
        if real(self._host, IPv6Address):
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


def host_port_error(reason: HostPortReason, at: int | None, cause: str | None) -> Exception:
    """The library's refusal of a host and port, with the host's own refusal as its cause."""
    error = HostPortSyntaxError(message_of(HostPortSyntaxError, reason, at), reason, at)
    if cause is not None:
        inner_reason = cast(HostReason, cause)
        error.__cause__ = HostSyntaxError(
            message_of(HostSyntaxError, inner_reason, at), inner_reason, at
        )
    return error
