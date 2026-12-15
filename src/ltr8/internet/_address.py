"""
Addresses, networks and EUIs: the reads, the writers, and the parsers that hold an address or a
network to a list of networks. An address is the host's ``IPv4Address`` or ``IPv6Address``, and
a network that holds host bits its ``IPv4Interface`` or ``IPv6Interface``: no ``IPv4Network``
holds ``10.0.0.1/8``. The host reads loosely, so every text goes through the library's own scan
first, and the host's type is made of the octets alone.
"""

from collections.abc import Callable, Iterable
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
)
from typing import Any, cast, final

from ._errors import (
    AddressConstraintError,
    AddressSyntaxError,
    Constraint,
    EuiSyntaxError,
    Fail,
    NetworkConstraintError,
    NetworkSyntaxError,
    constraint_of,
)
from ._frozen import Frozen, Parser, no_subclass, whole
from ._scan_address import (
    IPV4_WIDTH,
    IPV6_WIDTH,
    scan_eui,
    scan_ipv4,
    scan_ipv6,
    scan_network,
)
from ._text import WHOLE, part, read

_PACKED_V4 = cast(Any, IPv4Address).packed.fget
_PACKED_V6 = cast(Any, IPv6Address).packed.fget
_SCOPE = cast(Any, IPv6Address).scope_id.fget

# A network of either family, as the host holds it: with its host bits, or without.
IPNetwork = IPv4Interface | IPv6Interface | IPv4Network | IPv6Network


def _ipv4(octets: bytes) -> IPv4Address:
    return IPv4Address(octets)


def _ipv6(octets: bytes) -> IPv6Address:
    return IPv6Address(octets)


def parse_ipv4(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Address:
    """
    Reads an IPv4 address as RFC 3986 section 3.2.2 writes it: four decimal octets with no leading
    zero, separated by points, and nothing else.

    Raises:
        AddressSyntaxError: if the text is none. ``reason`` and ``index`` say why and where.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _ipv4(read(text, pos, endpos, lambda s: scan_ipv4(s, 0, len(s)), AddressSyntaxError))


def parse_ipv6(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Address:
    """
    Reads an IPv6 address as RFC 4291 section 2.2 writes it: eight groups of one to four
    hexadecimal digits in either case, ``::`` once for one group or more of zeros, and a dotted
    quad in the last 32 bits. A zone identifier is refused, though the host's type takes one.

    Raises:
        AddressSyntaxError: if the text is none. ``reason`` and ``index`` say why and where.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _ipv6(read(text, pos, endpos, lambda s: scan_ipv6(s, 0, len(s)), AddressSyntaxError))


def try_parse_ipv4(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Address | None:
    """As ``parse_ipv4``, with None in place of a refusal. A wrong type still raises."""
    return IPv4AddressParser().try_parse(text, pos, endpos)


def try_parse_ipv6(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Address | None:
    """As ``parse_ipv6``, with None in place of a refusal. A wrong type still raises."""
    return IPv6AddressParser().try_parse(text, pos, endpos)


def is_ipv4(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_ipv4`` reads the text, or the part of it, without a refusal."""
    return try_parse_ipv4(text, pos, endpos) is not None


def is_ipv6(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_ipv6`` reads the text, or the part of it, without a refusal."""
    return try_parse_ipv6(text, pos, endpos) is not None


def parse_ipv4_network(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Interface:
    """
    Reads an IPv4 network as RFC 4632 writes it: an address, ``/``, and a prefix length of one to
    three digits with no leading zero, at most 32. The host bits are kept, so the value is an
    ``IPv4Interface``, whose ``network`` is the ``IPv4Network`` of the same prefix.

    Raises:
        NetworkSyntaxError: if the text is none.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _interface4(
        read(text, pos, endpos, lambda s: scan_network(s, IPV4_WIDTH), NetworkSyntaxError)
    )


def parse_ipv6_network(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Interface:
    """
    Reads an IPv6 network as RFC 4291 section 2.3 writes it, host bits kept, as
    ``parse_ipv4_network`` reads one.

    Raises:
        NetworkSyntaxError: if the text is none.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _interface6(
        read(text, pos, endpos, lambda s: scan_network(s, IPV6_WIDTH), NetworkSyntaxError)
    )


def try_parse_ipv4_network(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Interface | None:
    """As ``parse_ipv4_network``, with None in place of a refusal."""
    try:
        return parse_ipv4_network(text, pos, endpos)
    except NetworkSyntaxError:
        return None


def try_parse_ipv6_network(text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Interface | None:
    """As ``parse_ipv6_network``, with None in place of a refusal."""
    try:
        return parse_ipv6_network(text, pos, endpos)
    except NetworkSyntaxError:
        return None


def is_ipv4_network(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_ipv4_network`` reads the text, or the part of it."""
    return try_parse_ipv4_network(text, pos, endpos) is not None


def is_ipv6_network(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_ipv6_network`` reads the text, or the part of it."""
    return try_parse_ipv6_network(text, pos, endpos) is not None


def _interface4(read_network: tuple[bytes, int]) -> IPv4Interface:
    octets, length = read_network
    return IPv4Interface((int.from_bytes(octets, "big"), length))


def _interface6(read_network: tuple[bytes, int]) -> IPv6Interface:
    octets, length = read_network
    return IPv6Interface((int.from_bytes(octets, "big"), length))


def parse_eui48(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bytes:
    """
    Reads an EUI-48 as RFC 9542 section 1.1 writes it: six octets of two hexadecimal digits in
    either case, separated by ``-`` throughout or, the library's choice, by ``:`` throughout.

    Raises:
        EuiSyntaxError: if the text is none.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return read(text, pos, endpos, lambda s: scan_eui(s, 6), EuiSyntaxError)


def parse_eui64(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bytes:
    """Reads an EUI-64, eight octets, as ``parse_eui48`` reads an EUI-48."""
    return read(text, pos, endpos, lambda s: scan_eui(s, 8), EuiSyntaxError)


def try_parse_eui48(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bytes | None:
    """As ``parse_eui48``, with None in place of a refusal."""
    try:
        return parse_eui48(text, pos, endpos)
    except EuiSyntaxError:
        return None


def try_parse_eui64(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bytes | None:
    """As ``parse_eui64``, with None in place of a refusal."""
    try:
        return parse_eui64(text, pos, endpos)
    except EuiSyntaxError:
        return None


def is_eui48(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_eui48`` reads the text, or the part of it."""
    return try_parse_eui48(text, pos, endpos) is not None


def is_eui64(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_eui64`` reads the text, or the part of it."""
    return try_parse_eui64(text, pos, endpos) is not None


def eui48_text(octets: bytes | bytearray | memoryview, /) -> str:
    """
    Writes six octets as RFC 9542 section 1.1 does: two upper-case hexadecimal digits an octet,
    separated by ``-``.

    Raises:
        TypeError: if the argument is no ``bytes``, ``bytearray`` or ``memoryview``.
        ValueError: if it is not six octets.
    """
    return _eui_text(octets, 6)


def eui64_text(octets: bytes | bytearray | memoryview, /) -> str:
    """Writes eight octets as ``eui48_text`` writes six."""
    return _eui_text(octets, 8)


def _eui_text(octets: object, count: int) -> str:
    if not isinstance(octets, bytes | bytearray | memoryview):
        raise TypeError(f"the octets must be bytes, not {type(octets).__name__}")
    held = memoryview(octets).tobytes()
    if len(held) != count:
        raise ValueError(f"an EUI of {count} octets is wanted")
    return "-".join(f"{octet:02X}" for octet in held)


def is_plain_address(value: object) -> bool:
    """Whether the value is an address of the host's, and no interface, which has a length."""
    return isinstance(value, IPv4Address | IPv6Address) and not isinstance(
        value, IPv4Interface | IPv6Interface
    )


def address_text(address: IPv4Address | IPv6Address, /) -> str:
    """
    Writes an address: the dotted quad, or RFC 5952 section 4's text, which is lower case with no
    leading zero in a group and the longest run of two groups or more of zeros compressed, the
    first where two are as long. The last 32 bits are written as a dotted quad under the
    IPv4-mapped prefix ``::ffff:0:0/96`` alone, whatever the host's own ``str`` does.

    Raises:
        TypeError: if the argument is no address, or is an interface, whose length is no part of
            an address.
        ValueError: if it has a zone identifier.
    """
    if not is_plain_address(address):
        raise TypeError(f"an address is wanted, not a {type(address).__name__}")
    if isinstance(address, IPv4Address):
        return ".".join(str(octet) for octet in _PACKED_V4(address))
    if isinstance(address, IPv6Address):
        if _SCOPE(address) is not None:
            raise ValueError("an address with a zone identifier is no address of the library")
        return _text6(_PACKED_V6(address))
    raise TypeError(f"an address is wanted, not a {type(address).__name__}")


def _text6(octets: bytes) -> str:
    groups = [octets[i] << 8 | octets[i + 1] for i in range(0, 16, 2)]
    if groups[:5] == [0] * 5 and groups[5] == 0xFFFF:
        return "::ffff:" + ".".join(str(octet) for octet in octets[12:])
    # The longest run of zeros of two or more, the first where two are as long.
    best, length, at = -1, 1, 0
    while at < 8:
        if groups[at] != 0:
            at += 1
            continue
        end = at
        while end < 8 and groups[end] == 0:
            end += 1
        if end - at > length:
            best, length = at, end - at
        at = end
    if best < 0:
        return ":".join(f"{group:x}" for group in groups)
    head = ":".join(f"{group:x}" for group in groups[:best])
    tail = ":".join(f"{group:x}" for group in groups[best + length :])
    return f"{head}::{tail}"


def network_text(network: IPNetwork, /) -> str:
    """
    Writes a network as its address's text, ``/`` and the prefix length. The address of an
    ``IPv4Interface`` or an ``IPv6Interface`` is written with its host bits.

    Raises:
        TypeError: if the argument is no network of the host's four types.
        ValueError: if its address has a zone identifier.
    """
    if isinstance(network, IPv4Interface | IPv6Interface):
        base = _network_of(network)
        return f"{address_text(_address_of(network))}/{base.prefixlen}"
    if isinstance(network, IPv4Network | IPv6Network):
        return f"{address_text(network.network_address)}/{network.prefixlen}"
    raise TypeError(f"a network is wanted, not a {type(network).__name__}")


def _network_of(interface: IPv4Interface | IPv6Interface) -> IPv4Network | IPv6Network:
    return interface.network


def _address_of(interface: IPv4Interface | IPv6Interface) -> IPv4Address | IPv6Address:
    # The address, apart from the interface: its octets and its zone are the base type's.
    if isinstance(interface, IPv4Interface):
        return IPv4Address(_PACKED_V4(interface))
    scope = _SCOPE(interface)
    if scope is not None:
        raise ValueError("an address with a zone identifier is no address of the library")
    return IPv6Address(_PACKED_V6(interface))


def _unzoned(network: IPv4Network | IPv6Network) -> None:
    # The host's IPv6Network holds a zone in its address, as IPv6Network("fe80::%eth0/64") does.
    if isinstance(network, IPv6Network) and _SCOPE(network.network_address) is not None:
        raise ValueError("a network with a zone identifier is no network of the library")


# The networks of an option, as a number and a length of each family, once resolved.

_Net = tuple[int, int]


def _resolve(
    name: str, given: object, width: int, *, empty_admits_nothing: bool
) -> tuple[_Net, ...]:
    """
    The set of networks that ``given`` holds, each as its prefix's number and length, sorted and
    without repeats. A ``str`` is read as a network is, host bits and all, and is never iterated.
    """
    if isinstance(given, str | bytes) or not isinstance(given, Iterable):
        raise TypeError(f"{name} must be an iterable of networks, not {type(given).__name__}")
    found: set[_Net] = set()
    for item in given:
        found.add(_net_of(name, item, width))
    if not found and empty_admits_nothing:
        raise ValueError(f"{name} is empty, and admits nothing")
    return tuple(sorted(found))


def _net_of(name: str, item: object, width: int) -> _Net:
    if isinstance(item, str):
        read_network = scan_network(part(item, 0, len(item)), width)
        if isinstance(read_network, Fail):
            raise ValueError(f"{name} holds a text that is no network of the family")
        octets, length = read_network
        return _masked(int.from_bytes(octets, "big"), length, width)
    if isinstance(item, IPv4Interface | IPv6Interface):
        found = _network_of(item)
        _address_of(item)
    elif isinstance(item, IPv4Network | IPv6Network):
        _unzoned(item)
        found = item
    else:
        raise TypeError(f"{name} holds a {type(item).__name__}, and no network")
    if found.max_prefixlen != width:
        raise ValueError(f"{name} holds a network of the other family")
    return int(found.network_address), found.prefixlen


def _masked(number: int, length: int, width: int) -> _Net:
    return number >> (width - length) << (width - length), length


def _within(number: int, length: int, nets: tuple[_Net, ...], width: int) -> bool:
    """Whether the network ``number/length`` is a subnet of one of ``nets``."""
    for prefix, size in nets:
        if length >= size and number >> (width - size) == prefix >> (width - size):
            return True
    return False


def _overlaps(number: int, length: int, nets: tuple[_Net, ...], width: int) -> bool:
    """Whether the network ``number/length`` overlaps one of ``nets``."""
    for prefix, size in nets:
        least = min(length, size)
        if number >> (width - least) == prefix >> (width - least):
            return True
    return False


@final
class IPv4AddressParser(Parser[IPv4Address]):
    """
    Reads an IPv4 address as ``parse_ipv4`` does, held to networks. It is immutable, so it may be
    shared between threads. Two parsers made of the same networks are equal, whatever the order
    they were given in, and equal parsers answer every text alike. Every option is by keyword.

    A network is a ``str`` as ``parse_ipv4_network`` reads, an ``IPv4Interface`` or an
    ``IPv4Network``. ``within`` admits an address inside one of its networks, and ``excluding``
    an address inside none of its. A list is any iterable but a ``str``, and a ``excluding`` that
    is empty excludes nothing: it is no option.

    Args:
        within: The networks that an address must be inside one of, or None.
        excluding: The networks that an address must be inside none of, or None.

    Raises:
        TypeError: if an option is no iterable of networks.
        ValueError: if ``within`` is empty, or a network is of the other family or is no network.
    """

    __slots__ = ("_excluding", "_within")

    _within: tuple[_Net, ...] | None
    _excluding: tuple[_Net, ...] | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self, *, within: Iterable[Any] | None = None, excluding: Iterable[Any] | None = None
    ) -> None:
        _set(self, *_two("within", "excluding", within, excluding, IPV4_WIDTH))

    @property
    def within(self) -> tuple[IPv4Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._within, IPv4Network, IPV4_WIDTH)

    @property
    def excluding(self) -> tuple[IPv4Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._excluding, IPv4Network, IPV4_WIDTH)

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Address:
        """
        As ``parse_ipv4`` reads, held to the options.

        Raises:
            AddressSyntaxError: if the text is no address.
            AddressConstraintError: if the address is one that an option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        address = parse_ipv4(text, pos, endpos)
        broken = _broken_address(address, self._within, self._excluding, IPV4_WIDTH)
        if broken is not None:
            raise constraint_of(AddressConstraintError, broken)
        return address

    def violation(self, address: IPv4Address, /) -> Constraint | None:
        """
        The option that the address breaks, ``'WITHIN'`` before ``'EXCLUDING'``, or None.

        Raises:
            TypeError: if the argument is no ``IPv4Address``.
        """
        if not isinstance(address, IPv4Address) or not is_plain_address(address):
            raise TypeError(f"an IPv4Address is wanted, not a {type(address).__name__}")
        return _broken_address(address, self._within, self._excluding, IPV4_WIDTH)

    def _key(self) -> tuple[Any, ...]:
        return (self._within, self._excluding)

    def _given(self) -> dict[str, Any]:
        return _given_networks(self.within, self.excluding)


@final
class IPv6AddressParser(Parser[IPv6Address]):
    """
    Reads an IPv6 address as ``parse_ipv6`` does, held to networks, as ``IPv4AddressParser`` holds
    an IPv4 address. An ``IPv6Address`` with a zone identifier is refused in an option and in
    ``violation``. An IPv4-mapped address is inside no network of IPv4.

    Args:
        within: The networks that an address must be inside one of, or None.
        excluding: The networks that an address must be inside none of, or None.

    Raises:
        TypeError: if an option is no iterable of networks.
        ValueError: if ``within`` is empty, or a network is of the other family or is no network.
    """

    __slots__ = ("_excluding", "_within")

    _within: tuple[_Net, ...] | None
    _excluding: tuple[_Net, ...] | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self, *, within: Iterable[Any] | None = None, excluding: Iterable[Any] | None = None
    ) -> None:
        _set(self, *_two("within", "excluding", within, excluding, IPV6_WIDTH))

    @property
    def within(self) -> tuple[IPv6Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._within, IPv6Network, IPV6_WIDTH)

    @property
    def excluding(self) -> tuple[IPv6Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._excluding, IPv6Network, IPV6_WIDTH)

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Address:
        """
        As ``parse_ipv6`` reads, held to the options.

        Raises:
            AddressSyntaxError: if the text is no address.
            AddressConstraintError: if the address is one that an option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        address = parse_ipv6(text, pos, endpos)
        broken = _broken_address(address, self._within, self._excluding, IPV6_WIDTH)
        if broken is not None:
            raise constraint_of(AddressConstraintError, broken)
        return address

    def violation(self, address: IPv6Address, /) -> Constraint | None:
        """
        The option that the address breaks, ``'WITHIN'`` before ``'EXCLUDING'``, or None.

        Raises:
            TypeError: if the argument is no ``IPv6Address``.
            ValueError: if it has a zone identifier.
        """
        if not isinstance(address, IPv6Address) or not is_plain_address(address):
            raise TypeError(f"an IPv6Address is wanted, not a {type(address).__name__}")
        if _SCOPE(address) is not None:
            raise ValueError("an address with a zone identifier is no address of the library")
        return _broken_address(address, self._within, self._excluding, IPV6_WIDTH)

    def _key(self) -> tuple[Any, ...]:
        return (self._within, self._excluding)

    def _given(self) -> dict[str, Any]:
        return _given_networks(self.within, self.excluding)


def _set(
    parser: Frozen, within: tuple[_Net, ...] | None, excluding: tuple[_Net, ...] | None
) -> None:
    object.__setattr__(parser, "_within", within)
    object.__setattr__(parser, "_excluding", excluding)


def _two(
    first: str, second: str, within: object, excluding: object, width: int
) -> tuple[tuple[_Net, ...] | None, tuple[_Net, ...] | None]:
    held = None if within is None else _resolve(first, within, width, empty_admits_nothing=True)
    left = (
        None
        if excluding is None
        else _resolve(second, excluding, width, empty_admits_nothing=False)
    )
    return held, left or None


def _as_networks(
    nets: tuple[_Net, ...] | None, kind: Callable[[tuple[int, int]], Any], width: int
) -> tuple[Any, ...] | None:
    del width
    return None if nets is None else tuple(kind(net) for net in nets)


def _given_networks(within: Any, excluding: Any) -> dict[str, Any]:
    given: dict[str, Any] = {}
    if within is not None:
        given["within"] = within
    if excluding is not None:
        given["excluding"] = excluding
    return given


def _broken_address(
    address: IPv4Address | IPv6Address,
    within: tuple[_Net, ...] | None,
    excluding: tuple[_Net, ...] | None,
    width: int,
) -> Constraint | None:
    number = int(address)
    if within is not None and not _within(number, width, within, width):
        return "WITHIN"
    if excluding is not None and _within(number, width, excluding, width):
        return "EXCLUDING"
    return None


@final
class IPv4NetworkParser(Parser[IPv4Network]):
    """
    Reads an IPv4 network as ``parse_ipv4_network`` does, and holds it to a rule that no option
    sets: no bit past its prefix is set. The value is an ``IPv4Network``, which holds nothing else.
    A network that breaks the rule is refused with the constraint ``'ZERO_HOST_BITS'``, before any
    option. It is immutable, so it may be shared between threads, and two parsers made of the same
    options, once resolved, are equal.

    ``min_prefix`` and ``max_prefix`` admit a prefix length at least and at most them, 0 to 32.
    ``within`` admits a subnet of one of its networks, and ``excluding`` a network that overlaps
    none of its. A list is any iterable but a ``str``, of networks as ``IPv4AddressParser`` takes
    them.

    Args:
        min_prefix: The least prefix length admitted, or None.
        max_prefix: The greatest prefix length admitted, or None.
        within: The networks that a network must be a subnet of one of, or None.
        excluding: The networks that a network must overlap none of, or None.

    Raises:
        TypeError: if a length is no ``int`` or a list is no iterable of networks.
        ValueError: if a length is outside 0 to 32, ``min_prefix`` is above ``max_prefix``,
            ``within`` is empty, or a network is of the other family or is no network.
    """

    __slots__ = ("_excluding", "_max", "_min", "_within")

    _min: int | None
    _max: int | None
    _within: tuple[_Net, ...] | None
    _excluding: tuple[_Net, ...] | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        min_prefix: int | None = None,
        max_prefix: int | None = None,
        within: Iterable[Any] | None = None,
        excluding: Iterable[Any] | None = None,
    ) -> None:
        _network_options(self, IPV4_WIDTH, min_prefix, max_prefix, within, excluding)

    @property
    def min_prefix(self) -> int | None:
        """The least prefix length admitted, or None."""
        return self._min

    @property
    def max_prefix(self) -> int | None:
        """The greatest prefix length admitted, or None."""
        return self._max

    @property
    def within(self) -> tuple[IPv4Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._within, IPv4Network, IPV4_WIDTH)

    @property
    def excluding(self) -> tuple[IPv4Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._excluding, IPv4Network, IPV4_WIDTH)

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Network:
        """
        As ``parse_ipv4_network`` reads, held to the rule and the options.

        Raises:
            NetworkSyntaxError: if the text is no network.
            NetworkConstraintError: if the network is one that the rule or an option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        interface = parse_ipv4_network(text, pos, endpos)
        broken = self.violation(interface)
        if broken is not None:
            raise constraint_of(NetworkConstraintError, broken)
        return cast(IPv4Network, _network_of(interface))

    def violation(self, network: IPv4Interface | IPv4Network, /) -> Constraint | None:
        """
        The rule or the option that the network breaks, the first of ``'ZERO_HOST_BITS'``,
        ``'MIN_PREFIX'``, ``'MAX_PREFIX'``, ``'WITHIN'`` and ``'EXCLUDING'``, or None.

        Raises:
            TypeError: if the argument is no ``IPv4Interface`` or ``IPv4Network``.
        """
        if not isinstance(network, IPv4Interface | IPv4Network):
            raise TypeError(f"an IPv4Network is wanted, not a {type(network).__name__}")
        return _broken_network(network, self._min, self._max, self._within, self._excluding, 32)

    def _key(self) -> tuple[Any, ...]:
        return (self._min, self._max, self._within, self._excluding)

    def _given(self) -> dict[str, Any]:
        return _given_prefixes(self._min, self._max) | _given_networks(self.within, self.excluding)


@final
class IPv6NetworkParser(Parser[IPv6Network]):
    """
    Reads an IPv6 network as ``parse_ipv6_network`` does, held to the rule and the options that
    ``IPv4NetworkParser`` holds an IPv4 network to, with prefix lengths 0 to 128. The value is an
    ``IPv6Network``. An address with a zone identifier is refused in an option and in
    ``violation``.

    Args:
        min_prefix: The least prefix length admitted, or None.
        max_prefix: The greatest prefix length admitted, or None.
        within: The networks that a network must be a subnet of one of, or None.
        excluding: The networks that a network must overlap none of, or None.

    Raises:
        TypeError: if a length is no ``int`` or a list is no iterable of networks.
        ValueError: if a length is outside 0 to 128, ``min_prefix`` is above ``max_prefix``,
            ``within`` is empty, or a network is of the other family or is no network.
    """

    __slots__ = ("_excluding", "_max", "_min", "_within")

    _min: int | None
    _max: int | None
    _within: tuple[_Net, ...] | None
    _excluding: tuple[_Net, ...] | None

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        min_prefix: int | None = None,
        max_prefix: int | None = None,
        within: Iterable[Any] | None = None,
        excluding: Iterable[Any] | None = None,
    ) -> None:
        _network_options(self, IPV6_WIDTH, min_prefix, max_prefix, within, excluding)

    @property
    def min_prefix(self) -> int | None:
        """The least prefix length admitted, or None."""
        return self._min

    @property
    def max_prefix(self) -> int | None:
        """The greatest prefix length admitted, or None."""
        return self._max

    @property
    def within(self) -> tuple[IPv6Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._within, IPv6Network, IPV6_WIDTH)

    @property
    def excluding(self) -> tuple[IPv6Network, ...] | None:
        """The networks as held, sorted and without repeats, or None."""
        return _as_networks(self._excluding, IPv6Network, IPV6_WIDTH)

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Network:
        """
        As ``parse_ipv6_network`` reads, held to the rule and the options.

        Raises:
            NetworkSyntaxError: if the text is no network.
            NetworkConstraintError: if the network is one that the rule or an option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        interface = parse_ipv6_network(text, pos, endpos)
        broken = self.violation(interface)
        if broken is not None:
            raise constraint_of(NetworkConstraintError, broken)
        return cast(IPv6Network, _network_of(interface))

    def violation(self, network: IPv6Interface | IPv6Network, /) -> Constraint | None:
        """
        The rule or the option that the network breaks, the first of ``'ZERO_HOST_BITS'``,
        ``'MIN_PREFIX'``, ``'MAX_PREFIX'``, ``'WITHIN'`` and ``'EXCLUDING'``, or None.

        Raises:
            TypeError: if the argument is no ``IPv6Interface`` or ``IPv6Network``.
            ValueError: if its address has a zone identifier.
        """
        if not isinstance(network, IPv6Interface | IPv6Network):
            raise TypeError(f"an IPv6Network is wanted, not a {type(network).__name__}")
        return _broken_network(network, self._min, self._max, self._within, self._excluding, 128)

    def _key(self) -> tuple[Any, ...]:
        return (self._min, self._max, self._within, self._excluding)

    def _given(self) -> dict[str, Any]:
        return _given_prefixes(self._min, self._max) | _given_networks(self.within, self.excluding)


def _network_options(
    parser: Frozen, width: int, least: object, most: object, within: object, excluding: object
) -> None:
    low = whole("min_prefix", least)
    high = whole("max_prefix", most)
    for name, bound in (("min_prefix", low), ("max_prefix", high)):
        if bound is not None and not 0 <= bound <= width:
            raise ValueError(f"{name} is outside 0 to {width}")
    if low is not None and high is not None and low > high:
        raise ValueError("min_prefix is above max_prefix")
    held, left = _two("within", "excluding", within, excluding, width)
    object.__setattr__(parser, "_min", low)
    object.__setattr__(parser, "_max", high)
    _set(parser, held, left)


def _given_prefixes(least: int | None, most: int | None) -> dict[str, Any]:
    given: dict[str, Any] = {}
    if least is not None:
        given["min_prefix"] = least
    if most is not None:
        given["max_prefix"] = most
    return given


def _broken_network(
    network: IPNetwork,
    least: int | None,
    most: int | None,
    within: tuple[_Net, ...] | None,
    excluding: tuple[_Net, ...] | None,
    width: int,
) -> Constraint | None:
    if isinstance(network, IPv4Interface | IPv6Interface):
        base = _network_of(network)
        address = _address_of(network)
        number = int(address)
        length = base.prefixlen
    else:
        _unzoned(network)
        number = int(network.network_address)
        length = network.prefixlen
    if number & ((1 << (width - length)) - 1):
        return "ZERO_HOST_BITS"
    if least is not None and length < least:
        return "MIN_PREFIX"
    if most is not None and length > most:
        return "MAX_PREFIX"
    if within is not None and not _within(number, length, within, width):
        return "WITHIN"
    if excluding is not None and _overlaps(number, length, excluding, width):
        return "EXCLUDING"
    return None
