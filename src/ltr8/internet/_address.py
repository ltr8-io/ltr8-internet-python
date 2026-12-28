"""
Addresses and networks as the host holds them: the reads of a network that keep its host bits, the
writers of an address and a network, and the networks of an option, which the formats share. An
address is the host's ``IPv4Address`` or ``IPv6Address``, and a network that holds host bits its
``IPv4Interface`` or ``IPv6Interface``: no ``IPv4Network`` holds ``10.0.0.1/8``. The host reads
loosely, so every text goes through the library's own scan first, and the host's type is made of
the octets alone.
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
from typing import Any, cast

from ._errors import Fail, NetworkSyntaxError
from ._frozen import real
from ._octets import Octets
from ._scan_address import IPV4_WIDTH, IPV6_WIDTH, scan_network
from ._text import WHOLE, read, scanned

# What a host value holds, read from the host's own storage and by nothing of a caller's subclass,
# whose ``__getattribute__``, properties and methods could answer anything. The host's own methods
# and properties, ``int(address)``, ``scope_id`` and ``prefixlen`` among them, look each slot up
# on the value, and so would ask the subclass. An address keeps its bits and its zone in slots,
# read by the member descriptors of the host's class. A network and an interface keep their fields
# in the instance's dict, read by the ``__dict__`` descriptor of the host's class, which a
# subclass cannot shadow, and an entry is found by its key alone. The host keeps the int it was
# given, which may be a caller's subclass, so each is made a plain int after. A value made past its
# constructor, as by ``object.__new__``, holds no slot and no entry.
_Read = Callable[[Any], object]
_BITS4: _Read = vars(IPv4Address)["_ip"].__get__
_BITS6: _Read = vars(IPv6Address)["_ip"].__get__
_SCOPE6: _Read = vars(IPv6Address)["_scope_id"].__get__
_FIELDS_NETWORK4: _Read = vars(IPv4Network)["__dict__"].__get__
_FIELDS_NETWORK6: _Read = vars(IPv6Network)["__dict__"].__get__
_FIELDS_INTERFACE4: _Read = vars(IPv4Interface)["__dict__"].__get__
_FIELDS_INTERFACE6: _Read = vars(IPv6Interface)["__dict__"].__get__


def _held(read: _Read, value: object) -> object:
    """What the host's slot holds, by its member descriptor, or None where the slot is unset."""
    try:
        return read(value)
    # A member descriptor runs nothing of a caller's, so the AttributeError of a slot unset is all
    # it raises: no test can tell this ``except`` from a wider one.
    except AttributeError:
        return None


def _field(fields: _Read, value: object, name: str) -> object:
    """
    The entry ``name`` of the value's instance dict, or None where it holds none. The dict may be
    a caller's subclass, whose own lookup could be asked, and a key of a subclass of ``str`` could
    compare as it likes; so the entries are walked by ``dict``'s own items, and a key is taken
    where it is a plain ``str`` that is the name.
    """
    for key, entry in dict.items(cast(dict[object, object], fields(value))):
        if type(key) is str and key == name:
            return entry
    return None


def _what(held: object) -> str:
    return "nothing" if held is None else f"a {type(held).__name__}"


def scope_of(address: object) -> object:
    """
    An IPv6 address's zone, or None. An IPv4 address holds none, and nor does a value of no
    address; a slot unset is no zone. Its bits refuse either after.
    """
    if not issubclass(type(address), IPv6Address):
        return None
    return _held(_SCOPE6, address)


def _network_fields(network: object) -> _Read:
    if issubclass(type(network), IPv4Network):
        return _FIELDS_NETWORK4
    if issubclass(type(network), IPv6Network):
        return _FIELDS_NETWORK6
    raise TypeError(f"a network is wanted, not a {type(network).__name__}")


def address_in(network: object) -> object:
    """A network's address, or a ``TypeError`` where the network holds none."""
    held = _field(_network_fields(network), network, "network_address")
    if held is None:
        raise TypeError("the network holds no address")
    return held


def bits_of(address: object, width: int) -> int:
    """
    The bits of an address of the family of ``width``, an interface's among them, as a plain
    ``int``: no method of the int the host keeps is asked. Bits outside the family's range are
    refused as bits given out of range are.
    """
    family = IPv4Address if width == IPV4_WIDTH else IPv6Address
    if not issubclass(type(address), family):
        raise TypeError(f"an {family.__name__} is wanted, not a {type(address).__name__}")
    held = _held(_BITS4 if width == IPV4_WIDTH else _BITS6, address)
    if not real(held, int):
        raise TypeError(f"the address holds {_what(held)}, and no int")
    number = int.__index__(held)
    if not 0 <= number < 1 << width:
        raise ValueError(f"the address's bits are outside 0 to 2^{width} - 1")
    return number


def packed4(address: object) -> bytes:
    """The four octets of an IPv4 address, of its bits made plain."""
    return bits_of(address, IPV4_WIDTH).to_bytes(IPV4_WIDTH // 8, "big")


def packed6(address: object) -> bytes:
    """The sixteen octets of an IPv6 address, of its bits made plain."""
    return bits_of(address, IPV6_WIDTH).to_bytes(IPV6_WIDTH // 8, "big")


def prefix_of(network: object, width: int) -> int:
    """A network's prefix length as a plain ``int``, refused outside 0 to ``width``."""
    held = _field(_network_fields(network), network, "_prefixlen")
    if not real(held, int):
        raise TypeError(f"the network holds {_what(held)}, and no prefix length")
    length = int.__index__(held)
    if not 0 <= length <= width:
        raise ValueError(f"the network's prefix length is outside 0 to {width}")
    return length


# A network of either family, as the host holds it: with its host bits, or without.
IPNetwork = IPv4Interface | IPv6Interface | IPv4Network | IPv6Network


def parse_ipv4_network(text: str | Octets, /, pos: int = 0, endpos: int = WHOLE) -> IPv4Interface:
    """
    Reads an IPv4 network as RFC 4632 writes it: an address, ``/``, and a prefix length of one to
    three digits with no leading zero, at most 32. The host bits are kept, so the value is an
    ``IPv4Interface``, whose ``network`` is the ``IPv4Network`` of the same prefix.

    Raises:
        NetworkSyntaxError: if the text is none.
        TypeError: if the text is not a ``str`` or octets, or a position is no ``int``.
    """
    return _interface4(
        read(
            text,
            pos,
            endpos,
            lambda s: scan_network(s, IPV4_WIDTH),
            NetworkSyntaxError,
            octets=True,
        )
    )


def parse_ipv6_network(text: str | Octets, /, pos: int = 0, endpos: int = WHOLE) -> IPv6Interface:
    """
    Reads an IPv6 network as RFC 4291 section 2.3 writes it, host bits kept, as
    ``parse_ipv4_network`` reads one.

    Raises:
        NetworkSyntaxError: if the text is none.
        TypeError: if the text is not a ``str`` or octets, or a position is no ``int``.
    """
    return _interface6(
        read(
            text,
            pos,
            endpos,
            lambda s: scan_network(s, IPV6_WIDTH),
            NetworkSyntaxError,
            octets=True,
        )
    )


def try_parse_ipv4_network(
    text: str | Octets, /, pos: int = 0, endpos: int = WHOLE
) -> IPv4Interface | None:
    """As ``parse_ipv4_network``, with None in place of a refusal, and no exception made."""
    found = scanned(text, pos, endpos, lambda s: scan_network(s, IPV4_WIDTH), octets=True)
    return None if found is None else _interface4(found)


def try_parse_ipv6_network(
    text: str | Octets, /, pos: int = 0, endpos: int = WHOLE
) -> IPv6Interface | None:
    """As ``parse_ipv6_network``, with None in place of a refusal, and no exception made."""
    found = scanned(text, pos, endpos, lambda s: scan_network(s, IPV6_WIDTH), octets=True)
    return None if found is None else _interface6(found)


def is_ipv4_network(text: str | Octets, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_ipv4_network`` reads the text, or the part of it."""
    return try_parse_ipv4_network(text, pos, endpos) is not None


def is_ipv6_network(text: str | Octets, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_ipv6_network`` reads the text, or the part of it."""
    return try_parse_ipv6_network(text, pos, endpos) is not None


def _interface4(read_network: tuple[bytes, int]) -> IPv4Interface:
    octets, length = read_network
    return IPv4Interface((int.from_bytes(octets, "big"), length))


def _interface6(read_network: tuple[bytes, int]) -> IPv6Interface:
    octets, length = read_network
    return IPv6Interface((int.from_bytes(octets, "big"), length))


def is_plain_address(value: object) -> bool:
    """Whether the value is an address of the host's, and no interface, which has a length."""
    if real(value, IPv4Interface) or real(value, IPv6Interface):
        return False
    return real(value, IPv4Address) or real(value, IPv6Address)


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
    if real(address, IPv4Address):
        return ".".join(str(octet) for octet in packed4(address))
    if real(address, IPv6Address):
        if scope_of(address) is not None:
            raise ValueError("an address with a zone identifier is no address of the library")
        return text6(packed6(address))
    raise TypeError(f"an address is wanted, not a {type(address).__name__}")


def text6(octets: bytes) -> str:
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
    if real(network, IPv4Interface) or real(network, IPv6Interface):
        base = network_of(network)
        return f"{address_text(address_of(network))}/{prefix_of(base, _width(base))}"
    if real(network, IPv4Network) or real(network, IPv6Network):
        width = _width(network)
        address = cast(IPv4Address | IPv6Address, address_in(network))
        return f"{address_text(address)}/{prefix_of(network, width)}"
    raise TypeError(f"a network is wanted, not a {type(network).__name__}")


def _width(network: IPv4Network | IPv6Network) -> int:
    return IPV4_WIDTH if issubclass(type(network), IPv4Network) else IPV6_WIDTH


def network_of(interface: IPv4Interface | IPv6Interface) -> IPv4Network | IPv6Network:
    """An interface's network, of its family, or a ``TypeError`` where it holds none."""
    four = issubclass(type(interface), IPv4Interface)
    if not (four or issubclass(type(interface), IPv6Interface)):
        raise TypeError(f"an interface is wanted, not a {type(interface).__name__}")
    held = _field(_FIELDS_INTERFACE4 if four else _FIELDS_INTERFACE6, interface, "network")
    if held is None:
        raise TypeError("the interface holds no network")
    if not issubclass(type(held), IPv4Network if four else IPv6Network):
        raise TypeError(f"the interface holds a {type(held).__name__}, and no network")
    return cast(IPv4Network | IPv6Network, held)


def address_of(interface: IPv4Interface | IPv6Interface) -> IPv4Address | IPv6Address:
    # The address, apart from the interface: its octets and its zone are the base type's.
    if real(interface, IPv4Interface):
        return IPv4Address(packed4(interface))
    scope = scope_of(interface)
    if scope is not None:
        raise ValueError("an address with a zone identifier is no address of the library")
    return IPv6Address(packed6(interface))


def unzoned(network: IPv4Network | IPv6Network) -> None:
    # The host's IPv6Network holds a zone in its address, as IPv6Network("fe80::%eth0/64") does.
    if real(network, IPv6Network) and scope_of(address_in(network)) is not None:
        raise ValueError("a network with a zone identifier is no network of the library")


# The networks of an option, as a number and a length of each family, once resolved.

Net = tuple[int, int]


def _resolve(
    name: str, given: object, width: int, *, empty_admits_nothing: bool
) -> tuple[Net, ...]:
    """
    The set of networks that ``given`` holds, each as its prefix's number and length, sorted and
    without repeats. A ``str`` is read as a network is, host bits and all, and is never iterated.
    """
    kind = type(given)
    if issubclass(kind, str | bytes) or not issubclass(kind, Iterable):
        raise TypeError(f"{name} must be an iterable of networks, not {type(given).__name__}")
    found: set[Net] = set()
    for item in cast(Iterable[object], given):
        found.add(_net_of(name, item, width))
    if not found and empty_admits_nothing:
        raise ValueError(f"{name} is empty, and admits nothing")
    return tuple(sorted(found))


def _net_of(name: str, item: object, width: int) -> Net:
    if real(item, str):
        read_network = scan_network(str.__str__(item), width)
        if isinstance(read_network, Fail):
            raise ValueError(f"{name} holds a text that is no network of the family")
        octets, length = read_network
        return _masked(int.from_bytes(octets, "big"), length, width)
    if real(item, IPv4Interface) or real(item, IPv6Interface):
        found = network_of(item)
        address_of(item)
    elif real(item, IPv4Network) or real(item, IPv6Network):
        unzoned(item)
        found = item
    else:
        raise TypeError(f"{name} holds a {type(item).__name__}, and no network")
    if _width(found) != width:
        raise ValueError(f"{name} holds a network of the other family")
    return bits_of(address_in(found), width), prefix_of(found, width)


def _masked(number: int, length: int, width: int) -> Net:
    return number >> (width - length) << (width - length), length


def is_within(number: int, length: int, nets: tuple[Net, ...], width: int) -> bool:
    """Whether the network ``number/length`` is a subnet of one of ``nets``."""
    for prefix, size in nets:
        if length >= size and number >> (width - size) == prefix >> (width - size):
            return True
    return False


def overlaps(number: int, length: int, nets: tuple[Net, ...], width: int) -> bool:
    """Whether the network ``number/length`` overlaps one of ``nets``."""
    for prefix, size in nets:
        least = min(length, size)
        if number >> (width - least) == prefix >> (width - least):
            return True
    return False


def networks_option(
    first: str, second: str, within: object, excluding: object, width: int
) -> tuple[tuple[Net, ...] | None, tuple[Net, ...] | None]:
    held = None if within is None else _resolve(first, within, width, empty_admits_nothing=True)
    left = (
        None
        if excluding is None
        else _resolve(second, excluding, width, empty_admits_nothing=False)
    )
    return held, left or None


def as_networks(
    nets: tuple[Net, ...] | None, kind: Callable[[tuple[int, int]], Any], width: int
) -> tuple[Any, ...] | None:
    del width
    return None if nets is None else tuple(kind(net) for net in nets)


def given_networks(within: Any, excluding: Any) -> dict[str, Any]:
    given: dict[str, Any] = {}
    if within is not None:
        given["within"] = within
    if excluding is not None:
        given["excluding"] = excluding
    return given
