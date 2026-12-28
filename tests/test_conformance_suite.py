"""
The project's conformance suite, the hub's ``conformance/cases/`` at the commit ``SUITE_PIN`` names,
which ``scripts/fetch-suite.sh`` brings into ``.suite/``.

``run_suite`` asks every case of a suite of the library and reports what it asked and what failed.
The test of the real suite and the tests that plant a wrong answer both go through it. A suite that
is not fetched, or is of another commit, fails. ``LTR8_HUB_INTERNET`` names a checkout of the hub to
read in place of ``.suite/``, so that a change of the suite is tried before the pin moves, and a
copy with wrong answers planted in it is shown to fail.
"""

import ast
import os
import re
from collections import Counter
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from functools import cache, partial
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
)
from pathlib import Path
from typing import Any

import pytest
from ltr8.unicode_units import code_point_length, lone_surrogate_index

from ltr8.internet import (
    AddressConstraintError,
    AddressSyntaxError,
    EuiFormat,
    EuiSyntaxError,
    HostFormat,
    HostName,
    HostNameConstraintError,
    HostNameFormat,
    HostPort,
    HostPortConstraintError,
    HostPortFormat,
    HostPortSyntaxError,
    HostSyntaxError,
    InternetConstraintError,
    InternetSyntaxError,
    Ipv4AddressFormat,
    Ipv4NetworkFormat,
    Ipv6AddressFormat,
    Ipv6NetworkFormat,
    Iri,
    IriConstraintError,
    IriFormat,
    IriSyntaxError,
    Mailbox,
    MailboxConstraintError,
    MailboxFormat,
    MailboxSyntaxError,
    NetworkConstraintError,
    NetworkSyntaxError,
    PunycodeLimitError,
    PunycodeSyntaxError,
    UriTemplate,
    UriTemplateConstraintError,
    UriTemplateExpansionError,
    UriTemplateFormat,
    UriTemplateSyntaxError,
    decode_punycode,
    encode_punycode,
    is_ipv4_network,
    is_ipv6_network,
    network_text,
    parse_ipv4_network,
    parse_ipv6_network,
    try_decode_punycode,
    try_parse_ipv4_network,
    try_parse_ipv6_network,
)
from tests import LONE
from tests.suite_reader import (
    Accepted,
    Broken,
    Case,
    Family,
    Format,
    NoParser,
    Refused,
    Shape,
    Written,
    read_suite,
)

ROOT = Path(__file__).resolve().parent.parent

# The cases of each file at the commit pinned, from the hub's table of the families, so that a
# moved pin shows what it brings.
FAMILIES = {
    "address-options.json": 164,
    "choice-eui-colon.json": 12,
    "choice-host-name.json": 56,
    "choice-host-port.json": 19,
    "choice-host.json": 12,
    "choice-ipv6-mixed.json": 10,
    "choice-length-limit.json": 331,
    "choice-mailbox.json": 60,
    "cidr-options.json": 185,
    "cidr-written.json": 11,
    "cidr.json": 159,
    "eui-written.json": 14,
    "eui.json": 225,
    "host-name-idna.json": 524,
    "host-name-ldh.json": 160,
    "host-patterns.json": 521,
    "host-port-options.json": 186,
    "host-port.json": 188,
    "host.json": 117,
    "ipv4.json": 208,
    "ipv6-written.json": 98,
    "ipv6.json": 223,
    "iri-characters.json": 410,
    "mailbox-options.json": 304,
    "mailbox.json": 160,
    "module-tables.json": 53,
    "octets.json": 1493,
    "punycode.json": 188,
    "reference-options.json": 163,
    "reference-structure.json": 216,
    "rfc3492.json": 44,
    "rfc3986.json": 140,
    "rfc3987.json": 32,
    "rfc6570.json": 303,
    "sampled.json": 165,
    "uri-characters.json": 293,
    "uri-template-expansion.json": 428,
    "uri-template-options.json": 92,
    "uri-template.json": 550,
    "uritemplate-test.json": 145,
}
TOTAL = 8_662
# What the hub's README lists under The capabilities, by the number of cases that mark each.
CAPABILITIES = {
    "octets": 1_541,
    "lone_surrogates": 116,
    "PREFIX_OF_COMPOSITE": 20,
    "TOO_LONG": 8,
    "NOT_UNICODE": 5,
}
# The port reads octets as well as a ``str``, so it asks the cases of ``octets``. A ``str`` holds a
# lone surrogate, so it asks those; its values hold every other value the suite states, so it asks
# the cases of ``TOO_LONG``, ``PREFIX_OF_COMPOSITE``, ``NOT_UNICODE`` and a network of the other
# family. It lacks nothing, and declares nothing.
DECLARED: frozenset[str] = frozenset()
SKIPPED: dict[str, int] = {}
# The cases that state an option below 0, which an unsigned integer could not hold. This port holds
# them, and refuses each.
BELOW_ZERO = {
    "choice-length-limit.uri-reference.refused.1",
    "choice-length-limit.uri-reference.refused.2",
    "choice-length-limit.iri-reference.refused.1",
    "choice-length-limit.iri-reference.refused.2",
    "choice-length-limit.uri-template.refused.1",
    "choice-length-limit.uri-template.refused.2",
    "choice-length-limit.mailbox.refused.1",
    "choice-length-limit.mailbox.refused.2",
    "cidr-options.cidr4.refused.1",
    "cidr-options.cidr4.refused.2",
    "cidr-options.cidr6.refused.1",
    "cidr-options.cidr6.refused.2",
    "host-port-options.refused.1",
    "host-port-options.refused.3",
    "uri-template-options.refused.1",
}
FORMATS_OF_THE_SUITE = {
    "host-name": 1_202,
    "iri-reference": 963,
    "mailbox": 974,
    "uri-template": 954,
    "uri-reference": 892,
    "uri-template-expansion": 667,
    "host-port": 536,
    "ipv6": 514,
    "ipv4": 412,
    "host": 286,
    "eui48": 257,
    "eui64": 214,
    "cidr4": 204,
    "punycode": 201,
    "cidr6": 155,
    "cidr4-network": 142,
    "cidr6-network": 89,
}
# The cases that read a text to a value and write it, by format, and the cases that write a value.
ACCEPTED = {
    "ipv4": 82,
    "ipv6": 139,
    "eui48": 17,
    "eui64": 12,
    "host-name": 282,
    "host": 72,
    "cidr4-network": 42,
    "cidr4": 64,
    "cidr6-network": 22,
    "cidr6": 23,
    "host-port": 179,
    "punycode": 94,
}
VALUES_WRITTEN = 833


def _text(value: Any) -> bool:
    return isinstance(value, str) and not any(0xD800 <= ord(c) < 0xE000 for c in value)


def _hex(size: int) -> Shape:
    return lambda value: (
        isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{size}}}", value) is not None
    )


def _is_int(value: Any) -> bool:
    return type(value) is int


def _bool(value: Any) -> bool:
    return type(value) is bool


def _fields(required: set[str], optional: set[str], **kinds: Shape) -> Shape:
    def shape(value: Any) -> bool:
        return (
            isinstance(value, dict)
            and required <= value.keys() <= required | optional
            and all(kinds[name](item) for name, item in value.items())
        )

    return shape


def _networks(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(item, str) for item in value)


_ADDRESS = _fields({"address", "prefix_length"}, set(), address=_text, prefix_length=_is_int)


def _host_value(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    if value.get("kind") == "name":
        return _fields({"kind", "ascii", "unicode"}, set(), kind=_text, ascii=_text, unicode=_text)(
            value
        )
    return _fields({"kind", "octets"}, set(), kind=_text, octets=_text)(value)


_REFERENCE = _fields(
    {"path", "relative"},
    {"scheme", "userinfo", "host", "host_kind", "port", "query", "fragment"},
    path=_text,
    relative=_bool,
    scheme=_text,
    userinfo=_text,
    host=_text,
    host_kind=_text,
    port=_text,
    query=_text,
    fragment=_text,
)
_ADDRESS_REASONS = {
    "UNEXPECTED_CHARACTER": True,
    "UNEXPECTED_END": True,
    "LEADING_ZERO": True,
    "OCTET_ABOVE_255": True,
    "OCTET_COUNT": True,
    "GROUP_TOO_LONG": True,
    "GROUP_COUNT": True,
    "SECOND_COMPRESSION": True,
}
_NETWORK_REASONS = {
    "SLASH": True,
    "PREFIX_LENGTH": True,
    "PREFIX_ABOVE_WIDTH": True,
    "ADDRESS": True,
}
_HOST_REASONS = {
    "EMPTY": True,
    "PERCENT_ENCODED": True,
    "TRAILING_DOT": True,
    "EMPTY_LABEL": True,
    "NOT_AN_A_LABEL": True,
    "LABEL_CHARACTER": True,
    "LABEL_HYPHEN": True,
    "RESERVED_HYPHENS": True,
    "NOT_NFC": True,
    "LEADING_COMBINING_MARK": True,
    "CHARACTER_NOT_PERMITTED": True,
    "LABEL_TOO_LONG": True,
    "LAST_LABEL_DIGIT": True,
    "BIDI_RULE": True,
    "NAME_TOO_LONG": False,
    "ZONE_IDENTIFIER": True,
    "NOT_IPV6": True,
    "NOT_IPV4": True,
}
_LENGTHS: dict[str, Shape] = {"min_length": _is_int, "max_length": _is_int}
_VALUE_OPTIONS = frozenset(
    {
        "within",
        "excluding",
        "min_prefix",
        "max_prefix",
        "zero_host_bits",
        "allow_idn",
        "allow_no_port",
        "min_port",
        "max_port",
        "allow_relative",
        "schemes",
        "allow_fragment",
        "max_level",
    }
)
_LISTS: dict[str, Shape] = {"within": _networks, "excluding": _networks}


def _format(
    value: Shape,
    options: Mapping[str, Shape],
    reasons: Mapping[str, bool],
    *,
    constraints: frozenset[str] = frozenset(),
    defaults: frozenset[str] = frozenset(),
    reads: bool = True,
    writes: bool = True,
) -> Format:
    return Format(
        value, options, reasons, constraints | frozenset(options), defaults, reads, writes
    )


FORMATS = {
    "ipv4": _format(_hex(8), _LISTS, _ADDRESS_REASONS),
    "ipv6": _format(_hex(32), _LISTS, _ADDRESS_REASONS),
    "cidr4": _format(_ADDRESS, {}, _NETWORK_REASONS),
    "cidr6": _format(_ADDRESS, {}, _NETWORK_REASONS),
    "cidr4-network": _format(
        _ADDRESS,
        {"min_prefix": _is_int, "max_prefix": _is_int} | _LISTS,
        _NETWORK_REASONS,
        constraints=frozenset({"zero_host_bits"}),
        defaults=frozenset({"zero_host_bits"}),
    ),
    "cidr6-network": _format(
        _ADDRESS,
        {"min_prefix": _is_int, "max_prefix": _is_int} | _LISTS,
        _NETWORK_REASONS,
        constraints=frozenset({"zero_host_bits"}),
        defaults=frozenset({"zero_host_bits"}),
    ),
    "eui48": _format(_hex(12), {}, {"DIGIT": True, "SEPARATOR": True, "LENGTH": True}),
    "eui64": _format(_hex(16), {}, {"DIGIT": True, "SEPARATOR": True, "LENGTH": True}),
    "host-name": _format(
        _fields({"ascii", "unicode"}, set(), ascii=_text, unicode=_text),
        {"allow_idn": _bool},
        _HOST_REASONS,
    ),
    "host": _format(_host_value, {}, _HOST_REASONS),
    "host-port": _format(
        _fields({"host"}, {"port"}, host=_host_value, port=_is_int),
        {"allow_idn": _bool, "allow_no_port": _bool, "min_port": _is_int, "max_port": _is_int},
        {
            "UNCLOSED_IP_LITERAL": True,
            "AFTER_IP_LITERAL": True,
            "UNBRACKETED_IPV6": True,
            "HOST": True,
            "HOST_TOO_LONG": False,
            "PORT": True,
            "PORT_RANGE": True,
        },
    ),
    "mailbox": _format(
        _fields({"local_part", "domain"}, set(), local_part=_text, domain=_text),
        {"allow_dot_atom_domain": _bool, "allow_internationalized": _bool} | _LENGTHS,
        {
            "MISSING_AT": True,
            "SECOND_AT": True,
            "EMPTY_LOCAL_PART": True,
            "EMPTY_DOMAIN": True,
            "EMPTY_ATOM": True,
            "CHARACTER": True,
            "LOCAL_PART_TOO_LONG": False,
            "DOMAIN": True,
            "DOMAIN_TOO_LONG": False,
        },
        defaults=frozenset({"max_length"}),
        writes=False,
    ),
    "uri-reference": _format(
        _REFERENCE,
        {"schemes": _networks, "allow_relative": _bool, "allow_fragment": _bool} | _LENGTHS,
        {
            "NON_ASCII": True,
            "CHARACTER": True,
            "PERCENT_ENCODING": True,
            "UNCLOSED_IP_LITERAL": True,
            "AFTER_IP_LITERAL": True,
            "IPV6_ADDRESS": True,
            "IP_FUTURE": True,
            "PORT": True,
            "COLON_IN_FIRST_SEGMENT": True,
        },
        defaults=frozenset({"max_length"}),
        writes=False,
    ),
    "iri-reference": _format(
        _REFERENCE,
        {"schemes": _networks, "allow_relative": _bool, "allow_fragment": _bool} | _LENGTHS,
        {
            "CHARACTER": True,
            "PERCENT_ENCODING": True,
            "PRIVATE_USE": True,
            "NOT_UCSCHAR": True,
            "UNCLOSED_IP_LITERAL": True,
            "AFTER_IP_LITERAL": True,
            "IPV6_ADDRESS": True,
            "IP_FUTURE": True,
            "PORT": True,
            "COLON_IN_FIRST_SEGMENT": True,
        },
        defaults=frozenset({"max_length"}),
        writes=False,
    ),
    "uri-template": _format(
        _fields(
            {"level", "variables"},
            set(),
            level=_is_int,
            variables=lambda value: isinstance(value, list) and all(map(_text, value)),
        ),
        {"max_level": _is_int} | _LENGTHS,
        {
            "LITERAL": True,
            "NOT_UCSCHAR": True,
            "PERCENT_ENCODING": True,
            "UNCLOSED_EXPRESSION": True,
            "RESERVED_OPERATOR": True,
            "VARIABLE_NAME": True,
            "MODIFIER": True,
        },
        defaults=frozenset({"max_length"}),
        writes=False,
    ),
    "uri-template-expansion": _format(
        _fields(
            {"template", "variables"},
            set(),
            template=_text,
            variables=lambda value: isinstance(value, dict),
        ),
        {},
        {"PREFIX_OF_COMPOSITE": False, "NOT_UNICODE": False},
        reads=False,
    ),
    "punycode": _format(
        _text,
        {},
        {"DIGIT": True, "TRUNCATED": True, "NOT_BASIC": True, "OVERFLOW": True}
        | {"CODE_POINT": True, "TOO_LONG": True},
    ),
}

# What the library answers, as the suite states it.

Read = Callable[..., Any]
_ERRORS: dict[str, tuple[type[InternetSyntaxError[Any]], type[InternetConstraintError] | None]] = {
    "ipv4": (AddressSyntaxError, AddressConstraintError),
    "ipv6": (AddressSyntaxError, AddressConstraintError),
    "cidr4": (NetworkSyntaxError, NetworkConstraintError),
    "cidr6": (NetworkSyntaxError, NetworkConstraintError),
    "cidr4-network": (NetworkSyntaxError, NetworkConstraintError),
    "cidr6-network": (NetworkSyntaxError, NetworkConstraintError),
    "eui48": (EuiSyntaxError, None),
    "eui64": (EuiSyntaxError, None),
    "host-name": (HostSyntaxError, HostNameConstraintError),
    "host": (HostSyntaxError, None),
    "host-port": (HostPortSyntaxError, HostPortConstraintError),
    "mailbox": (MailboxSyntaxError, MailboxConstraintError),
    "uri-reference": (IriSyntaxError, IriConstraintError),
    "iri-reference": (IriSyntaxError, IriConstraintError),
    "uri-template": (UriTemplateSyntaxError, UriTemplateConstraintError),
    "punycode": (PunycodeSyntaxError, None),
}
# The format of each of the suite's formats, made of a case's options and, where it is given one, a
# refusal of the caller's.
_FORMATS: dict[str, Callable[..., Any]] = {
    "ipv4": Ipv4AddressFormat,
    "ipv6": Ipv6AddressFormat,
    "cidr4-network": Ipv4NetworkFormat,
    "cidr6-network": Ipv6NetworkFormat,
    "eui48": partial(EuiFormat, width="eui48"),
    "eui64": partial(EuiFormat, width="eui64"),
    "host-name": HostNameFormat,
    "host": HostFormat,
    "host-port": HostPortFormat,
    "mailbox": MailboxFormat,
    "uri-reference": partial(IriFormat, grammar="uri"),
    "iri-reference": IriFormat,
    "uri-template": UriTemplateFormat,
}
# The reads that are no format's: a network that may hold host bits, which the library reads to an
# interface, and a Punycode. Each raises, answers None, and answers whether.
_PLAIN: dict[str, tuple[Read, Read, Read]] = {
    "cidr4": (parse_ipv4_network, try_parse_ipv4_network, is_ipv4_network),
    "cidr6": (parse_ipv6_network, try_parse_ipv6_network, is_ipv6_network),
    "punycode": (
        decode_punycode,
        try_decode_punycode,
        lambda text, pos, endpos: try_decode_punycode(text, pos, endpos) is not None,
    ),
}
# The network that may hold host bits, read to the parts that a network format writes.
_WITH_HOST_BITS: dict[str, Read] = {
    "cidr4-network": try_parse_ipv4_network,
    "cidr6-network": try_parse_ipv6_network,
}


@dataclass(frozen=True)
class Stated:
    """What a value function made of the parts it was handed: the value as the suite states it."""

    value: Any


def _octets(width: int) -> Callable[[int], Stated]:
    return lambda bits: Stated(bits.to_bytes(width).hex())


def _network(width: int) -> Callable[[int, int], Stated]:
    return lambda bits, length: Stated(
        {"address": bits.to_bytes(width).hex(), "prefix_length": length}
    )


def _name_of(ascii_name: str, unicode_name: str, *port: int | None) -> Stated:
    return Stated(_with_port({"kind": "name", "ascii": ascii_name, "unicode": unicode_name}, port))


def _address_of(kind: str, width: int) -> Callable[..., Stated]:
    return lambda bits, *port: Stated(
        _with_port({"kind": kind, "octets": bits.to_bytes(width).hex()}, port)
    )


def _with_port(host: dict[str, Any], port: tuple[int | None, ...]) -> Any:
    if not port:
        return host
    return {"host": host} if port[0] is None else {"host": host, "port": port[0]}


def _reference_of(*parts: str | None) -> Stated:
    names = ("scheme", "userinfo", "host", "host_kind", "port", "path", "query", "fragment")
    stated: dict[str, Any] = {"relative": parts[0] is None}
    stated |= {name: part for name, part in zip(names, parts, strict=True) if part is not None}
    return Stated(stated)


_HOST_FUNCTIONS = (_name_of, _address_of("ipv4", 4), _address_of("ipv6", 16))
# The value functions of each format's ``read_value``, which make what the suite states.
_VALUE_FUNCTIONS: dict[str, tuple[Callable[..., Stated], ...]] = {
    "ipv4": (_octets(4),),
    "ipv6": (_octets(16),),
    "cidr4-network": (_network(4),),
    "cidr6-network": (_network(16),),
    "eui48": (_octets(6),),
    "eui64": (_octets(8),),
    "host-name": (lambda a, u: Stated({"ascii": a, "unicode": u}),),
    "host": _HOST_FUNCTIONS,
    "host-port": _HOST_FUNCTIONS,
    "mailbox": (lambda local, domain: Stated({"local_part": local, "domain": domain}),),
    "uri-reference": (_reference_of,),
    "iri-reference": (_reference_of,),
    "uri-template": (lambda level, names: Stated({"level": level, "variables": list(names)}),),
}


def options_of(case: Case, *, without: frozenset[str] = frozenset()) -> dict[str, Any]:
    """The options of the case as the library takes them."""
    return {name: option for name, option in case.options.items() if name not in without}


def format_of(case: Case, **refusals: Any) -> Any:
    """The format of the case, made of its options and of any refusal given."""
    return _FORMATS[case.format](**options_of(case), **refusals)


def _reads(case: Case) -> Iterator[tuple[str, Read, Read, Read]]:
    """
    Each read the library has for the case's format, made with its options: its name, the read that
    raises, the one that answers None, and the one that answers whether. A format is asked its read
    of its own type and its read through the value functions of the suite.
    """
    if case.format in _PLAIN:
        read, attempt, valid = _PLAIN[case.format]
        yield getattr(read, "__qualname__", "read"), read, attempt, valid
        return
    fmt = format_of(case)
    name = type(fmt).__name__
    yield f"{name}.read", fmt.read, fmt.try_read, fmt.is_valid
    functions = _VALUE_FUNCTIONS[case.format]

    def read_value(text: str, pos: int, endpos: int) -> Any:
        return fmt.read_value(text, *functions, pos, endpos)

    def try_read_value(text: str, pos: int, endpos: int) -> Any:
        return fmt.try_read_value(text, *functions, pos, endpos)

    yield f"{name}.read_value", read_value, try_read_value, fmt.is_valid


# A case is asked of its text alone, and of its text in a larger one whose characters on either side
# would change the answer if they were read, and whose length in UTF-8 is not its length.
_BEFORE = '\U000000e9/*;a="'
_AFTER = f'";b=\U0001f600{LONE}/'

# How many cases were asked the writer, for the test that counts them.
WRITTEN: Counter[str] = Counter()
# How many text cases were asked as their octets, for the test that counts them.
ASKED_AS_OCTETS: set[str] = set()


def host_value(host: Any) -> dict[str, Any]:
    """A host as the suite states it."""
    if isinstance(host, HostName):
        return {"kind": "name", "ascii": host.ascii, "unicode": host.unicode}
    if isinstance(host, IPv4Address):
        return {"kind": "ipv4", "octets": host.packed.hex()}
    if isinstance(host, IPv6Address):
        return {"kind": "ipv6", "octets": host.packed.hex()}
    raise AssertionError(f"{host!r} is no host")


def value_of(fmt: str, value: Any) -> Any:
    """What a read answered, as the suite states a value."""
    if isinstance(value, Stated):
        return value.value
    expected: type | tuple[type, ...]
    match fmt:
        case "ipv4" | "ipv6":
            expected = IPv4Address if fmt == "ipv4" else IPv6Address
            assert type(value) is expected
            return value.packed.hex()
        case "cidr4" | "cidr6":
            assert type(value) is (IPv4Interface if fmt == "cidr4" else IPv6Interface)
            return {"address": value.ip.packed.hex(), "prefix_length": value.network.prefixlen}
        case "cidr4-network" | "cidr6-network":
            assert type(value) is (IPv4Network if fmt == "cidr4-network" else IPv6Network)
            return {
                "address": value.network_address.packed.hex(),
                "prefix_length": value.prefixlen,
            }
        case "eui48" | "eui64":
            assert type(value) is bytes
            return value.hex()
        case "host-name":
            assert type(value) is HostName
            return {"ascii": value.ascii, "unicode": value.unicode}
        case "host":
            return host_value(value)
        case "host-port":
            assert type(value) is HostPort
            stated: dict[str, Any] = {"host": host_value(value.host)}
            if value.port is not None:
                stated["port"] = value.port
            return stated
        case "mailbox":
            assert type(value) is Mailbox
            return {"local_part": value.local_part, "domain": value.domain}
        case "uri-reference" | "iri-reference":
            assert type(value) is Iri
            stated = {"path": value.path, "relative": value.is_relative}
            for name in ("scheme", "userinfo", "host", "host_kind", "port", "query", "fragment"):
                if getattr(value, name) is not None:
                    stated[name] = getattr(value, name)
            return stated
        case "uri-template":
            assert type(value) is UriTemplate
            return {"level": value.level, "variables": list(value.variables)}
        case "punycode":
            assert type(value) is str
            return value
    raise AssertionError(f"no value of {fmt}")


def _value_parts(fmt: str, value: Any) -> tuple[Any, ...] | None:
    """The parts that a format's ``write_value`` takes for a value read, where it has one."""
    match fmt:
        case "ipv4" | "ipv6":
            return (int(value),)
        case "cidr4-network" | "cidr6-network":
            return int(value.network_address), value.prefixlen
        case "eui48" | "eui64":
            return (int.from_bytes(value),)
    return None


def _written(case: Case, value: Any) -> list[str]:
    """
    The texts that the library writes for a value that a read answered: the format's ``write``,
    which is the text, and its ``write_value``, of the value's parts, where it has one. A text that
    is no format's is written as before.
    """
    match case.format:
        case "cidr4" | "cidr6":
            return [network_text(value)]
        case "punycode":
            return [encode_punycode(value)]
    fmt = format_of(case)
    written = [fmt.write(value)]
    parts = _value_parts(case.format, value)
    if parts is not None:
        written.append(fmt.write_value(*parts))
    return written


def judge(case: Case) -> list[str]:
    """What the library answers that the case does not state, a line for each entry point."""
    if isinstance(case.outcome, NoParser):
        try:
            format_of(case)
        except ValueError:
            return []
        except Exception as error:  # whatever else is raised fails the case, and not the run
            return [f"options: the options raise {error!r}, and not a ValueError"]
        return ["options: the options make a parser"]
    if case.value is not None:
        return _judge_written_value(case)
    if case.octets is not None:
        return _asked("octets", _judge_octets, case, case.octets, _expected(case, 0))
    if case.text is None:
        raise AssertionError(f"{case.id} has no text")
    text = case.text
    failures: list[str] = []
    wanted = _expected(case, 0)
    larger = _BEFORE + text + _AFTER
    start = len(_BEFORE)
    expected = _expected(case, start)
    for name, read, attempt, valid in _reads(case):
        answer = _answer(case.format, read, text, 0, len(text))
        if answer != wanted:
            failures.append(f"read: {name}: {answer}, and not {wanted}")
        answer = _answer(case.format, read, larger, start, start + len(text))
        if answer != expected:
            failures.append(f"range: {name} in a larger text: {answer}, and not {expected}")
        tried = _answer(case.format, attempt, text, 0, len(text), raising=False)
        if tried != (wanted if wanted[0] == "read" else ("read", None)):
            failures.append(f"try: {name}, the read that answers None: {tried}")
        if valid(text, 0, len(text)) is not (wanted[0] == "read"):
            failures.append(f"valid: is_valid of {name}: {wanted[0] != 'read'}")
    if case.format in _FORMATS:
        failures += _asked("text", _judge_text, case, larger, start)
        failures += _asked("refusal", _judge_refusals, case, larger, start)
        failures += _asked("value", _judge_value, case)
    if isinstance(case.outcome, Accepted):
        failures += _asked("written", _judge_accepted, case, case.outcome)
    if case.format in OCTET_FORMATS and lone_surrogate_index(text) is None:
        # Every text is asked as its UTF-8 too, its index then counting octets.
        ASKED_AS_OCTETS.add(case.id)
        failures += _asked("octets", _judge_octets, case, text.encode(), _in_octets(text, wanted))
    return failures


# The formats whose reads take octets: all but a template's and Punycode's.
OCTET_FORMATS = (frozenset(_FORMATS) - {"uri-template"}) | {"cidr4", "cidr6"}
# The octets either side of a range of octets: a character of two octets before, and one of four
# and an octet that is no UTF-8 after, so that a read past the range is refused or misplaced.
_BEFORE_OCTETS = _BEFORE.encode()
_AFTER_OCTETS = '";b=\U0001f600'.encode() + b"\xff/"


def _in_octets(text: str, wanted: tuple[object, ...]) -> tuple[object, ...]:
    """An answer whose index counts code points of ``text``, with its index counting octets."""
    if wanted[0] in ("refused", "limit") and isinstance(wanted[2], int):
        return (*wanted[:2], len(text[: wanted[2]].encode()))
    return wanted


def _moved(wanted: tuple[object, ...], start: int) -> tuple[object, ...]:
    if wanted[0] in ("refused", "limit") and isinstance(wanted[2], int):
        return (*wanted[:2], wanted[2] + start)
    return wanted


def _judge_octets(case: Case, octets: bytes, wanted: tuple[object, ...]) -> list[str]:
    """
    The octets of a text, or the octets a case states: each read of them, as ``bytes``, a
    ``bytearray`` and a ``memoryview``, and of their range in larger octets, answers as the case
    says, an index counting octets; the text as given is their UTF-8; and a refusal of the
    caller's is handed the very octets and their range.
    """
    failures: list[str] = []
    larger = bytearray(_BEFORE_OCTETS + octets + _AFTER_OCTETS)
    start = len(_BEFORE_OCTETS)
    end = start + len(octets)
    expected = _moved(wanted, start)
    for name, read, attempt, valid in _reads(case):
        for given in (octets, bytearray(octets), memoryview(octets)):
            answer = _answer(case.format, read, given, 0, len(octets))  # type: ignore[arg-type]
            if answer != wanted:
                failures.append(f"octets: {name} of {type(given).__name__}: {answer}")
        answer = _answer(case.format, read, larger, start, end)  # type: ignore[arg-type]
        if answer != expected:
            failures.append(f"octets: {name} of a range of larger octets: {answer}")
        tried = _answer(case.format, attempt, octets, 0, len(octets), raising=False)  # type: ignore[arg-type]
        if tried != (wanted if wanted[0] == "read" else ("read", None)):
            failures.append(f"octets: the read of {name} that answers None: {tried}")
        if valid(octets, 0, len(octets)) is not (wanted[0] == "read"):
            failures.append(f"octets: is_valid of {name}")
    if case.format not in _FORMATS:
        return failures
    fmt = format_of(case)
    piece = fmt.try_read_str(larger, start, end)
    if piece != (octets.decode() if wanted[0] == "read" else None):
        failures.append(f"octets: try_read_str answered {piece!a}")
    reading, writing = Recorder(), Recorder()
    recording = format_of(case, read_refusal=reading, write_refusal=writing)
    recording.try_read(larger, start, end)
    recording.is_valid(larger, start, end)
    recording.try_read_str(larger, start, end)
    if reading.calls or writing.calls:
        failures.append(f"octets: a quiet read called {reading.calls + writing.calls}")
    if wanted[0] == "read":
        return failures
    try:
        recording.read(larger, start, end)
        failures.append("octets: the read answered octets refused")
    except Recorded as error:
        if error.handed[0] is not larger or error.handed[1:3] != (start, end):
            failures.append(f"octets: {error.method} was handed other octets or another range")
        count = code_point_length(larger, start, end)
        answer = _recorded(Recorded(error.method, error.handed[3:]), recording, count)
        if answer != _moved(wanted, start)[:3]:
            failures.append(f"octets: the read's refusal was handed {answer}")
    return failures


def _asked(name: str, judgement: Callable[..., list[str]], *given: Any) -> list[str]:
    """A judgement of the case, whose exception fails it under its name, after the reads."""
    try:
        return judgement(*given)
    except Exception as error:  # a judgement that raises fails the case, and the others are asked
        return [f"{name}: raised {error!r}"]


def _judge_text(case: Case, larger: str, start: int) -> list[str]:
    """The text as given: ``read_str`` of the range and ``write_str`` answer as the read does."""
    assert case.text is not None
    text = case.text
    fmt = format_of(case)
    end = start + len(text)
    failures: list[str] = []
    wanted = _expected(case, 0)
    if wanted[0] == "read":
        for name, answer in (
            ("read_str", fmt.read_str(larger, start, end)),
            ("try_read_str", fmt.try_read_str(larger, start, end)),
            ("write_str", fmt.write_str(text)),
        ):
            if answer != text or type(answer) is not str:
                failures.append(f"text: {name} answered {answer!a}, and not the text")
        if not fmt.is_writable_str(text):
            failures.append("text: is_writable_str of a text read is False")
        return failures
    if fmt.try_read_str(larger, start, end) is not None:
        failures.append("text: try_read_str answered a text refused")
    if fmt.is_writable_str(text):
        failures.append("text: is_writable_str of a text refused is True")
    for name, read, at in (
        ("read_str", lambda t, p, e: Stated(fmt.read_str(larger, start, end)), start),
        ("write_str", lambda t, p, e: Stated(fmt.write_str(text)), 0),
    ):
        answer = _answer(case.format, read, text, 0, len(text))
        if answer != _expected(case, at):
            failures.append(f"text: {name} refused {answer}, and not {_expected(case, at)}")
    return failures


class Recorded(Exception):
    """What the caller's refusal answers: the method called, and all that it was handed."""

    def __init__(self, method: str, handed: tuple[Any, ...]) -> None:
        super().__init__(method)
        self.method = method
        self.handed = handed


class Recorder:
    """A refusal of the caller's that records each call, for a read or a write, as ``Recorded``."""

    def __init__(self) -> None:
        self.calls: list[str] = []

    def __getattr__(self, method: str) -> Callable[..., Recorded]:
        if method.startswith("_"):
            raise AttributeError(method)

        def refuse(*handed: Any) -> Recorded:
            self.calls.append(method)
            return Recorded(method, handed)

        return refuse


def _recorded(error: Recorded, fmt: Any, at: int) -> tuple[object, ...]:
    """What a refusal of the caller's was handed, as ``_expected`` states an answer: the figures
    it was handed are judged here, and a fault is answered in their place."""
    method, handed = error.method, error.handed
    if handed[0] is not fmt:
        return ("raised", f"{method} was handed {handed[0]!r}, and not the format")
    rest = handed[1:]
    if method == "syntax":
        return ("refused", rest[0], rest[1])
    if method == "host_bits":
        return ("broken", "ZERO_HOST_BITS")
    constraint = rest[0]
    if method in ("length", "bound"):
        figure, bound = rest[1], rest[2]
        held = getattr(fmt, constraint.lower())
        past = figure < bound if constraint.startswith("MIN_") else figure > bound
        if bound != held or not past:
            return ("raised", f"{method} was handed {figure} and {bound}, and the format {held}")
        if method == "length" and figure != at:
            return ("raised", f"length was handed a count of {figure}, and not {at}")
    return ("broken", constraint)


def _judge_refusals(case: Case, larger: str, start: int) -> list[str]:
    """
    A format of the caller's refusals: a refused read raises what the read refusal answers, handed
    the very text, the range and the format, and why; a refused write, what the write refusal
    answers, handed the text; and a quiet read and a check call neither.
    """
    assert case.text is not None
    text = case.text
    reading, writing = Recorder(), Recorder()
    fmt = format_of(case, read_refusal=reading, write_refusal=writing)
    end = start + len(text)
    fmt.try_read(larger, start, end)
    fmt.is_valid(larger, start, end)
    fmt.try_read_str(larger, start, end)
    fmt.is_writable_str(text)
    if reading.calls or writing.calls:
        return [f"refusal: a quiet read called {reading.calls + writing.calls}"]
    wanted = _expected(case, start)
    if wanted[0] == "read":
        return []
    failures: list[str] = []
    try:
        fmt.read(larger, start, end)
        failures.append("refusal: the read answered a text refused")
    except Recorded as error:
        if error.handed[:3] != (larger, start, end) or error.handed[0] is not larger:
            failures.append(f"refusal: {error.method} was handed another text or range")
        count = code_point_length(text)
        answer = _recorded(Recorded(error.method, error.handed[3:]), fmt, count)
        if answer != wanted:
            failures.append(f"refusal: the read's refusal was handed {answer}, and not {wanted}")
    try:
        fmt.write_str(text)
        failures.append("refusal: the write wrote a text refused")
    except Recorded as error:
        handed = error.handed
        if error.method == "length":
            # A length is handed no text, and the count of the text it was given.
            answer = _recorded(error, fmt, code_point_length(text))
        elif handed[0] is not text:
            answer = ("raised", f"{error.method} was handed another text")
        else:
            answer = _recorded(Recorded(error.method, handed[1:]), fmt, 0)
        if answer != _expected(case, 0):
            failures.append(f"refusal: the write's refusal was handed {answer}")
    return failures


def _judge_value(case: Case) -> list[str]:
    """
    The judgement of a value by the format's options: a value read with no option on the value is
    written by the format, or refused for the constraint the case names. A network with host bits
    is held as its parts, since the host's network holds none.
    """
    assert case.text is not None
    if isinstance(case.outcome, Refused):
        return []
    if isinstance(case.outcome, Broken) and case.outcome.constraint not in _VALUE_OPTIONS:
        # A length is of a text, and ``_judge_text`` asks it of the write.
        return []
    fmt = format_of(case)
    wanted = case.outcome.constraint.upper() if isinstance(case.outcome, Broken) else None
    if case.format in _WITH_HOST_BITS:
        interface = _WITH_HOST_BITS[case.format](case.text)
        if interface is None:
            return ["value: the text is not read without the options on the value"]
        parts = (int(interface.ip), interface.network.prefixlen)

        def write() -> str:
            return str(fmt.write_value(*parts))

        writable = fmt.is_writable_value(*parts)
    else:
        value = format_of(replace(case, options=options_of(case, without=_VALUE_OPTIONS))).try_read(
            case.text
        )
        if value is None:
            return ["value: the text is not read without the options on the value"]

        def write() -> str:
            return str(fmt.write(value))

        writable = fmt.is_writable(value)
    if writable is not (wanted is None):
        return [f"value: is_writable answered {writable}"]
    try:
        write()
    except InternetConstraintError as error:
        return [] if error.constraint == wanted else [f"value: refused for {error.constraint}"]
    return [] if wanted is None else [f"value: written, and not refused for {wanted}"]


def _judge_written_value(case: Case) -> list[str]:
    """A case of a value: the library writes it, or refuses to."""
    WRITTEN[case.id] += 1
    assert case.value is not None
    try:
        written = _write_value(case.format, case.value)
    except (ValueError, UriTemplateExpansionError) as error:
        if isinstance(case.outcome, Refused):
            reason = getattr(error, "reason", None) or getattr(error, "limit", "TOO_LONG")
            if reason != case.outcome.reason:
                return [f"value: refused for {reason}"]
            if (reason in _limits()) is not isinstance(error, PunycodeLimitError):
                return [f"value: refused as {type(error).__name__}, which the README's limits say"]
            return []
        return [f"value: refused: {error!r}"]
    if not isinstance(case.outcome, Written):
        return [f"value: written {written!a}, and not refused"]
    if written != case.outcome.text:
        return [f"value: {written!a}, and not {case.outcome.text!a}"]
    return []


def _one(texts: list[str]) -> str:
    """The text that every write of a value wrote, or what tells them apart."""
    return texts[0] if len(set(texts)) == 1 else f"the writes differ: {texts!a}"


def _write_value(fmt: str, value: Any) -> str:
    match fmt:
        case "ipv4" | "ipv6":
            octets = bytes.fromhex(value)
            address = Ipv4AddressFormat if fmt == "ipv4" else Ipv6AddressFormat
            made: Any = IPv4Address(octets) if fmt == "ipv4" else IPv6Address(octets)
            plain = address.STANDARD
            return _one([plain.write(made), plain.write_value(int.from_bytes(octets))])
        case "cidr4":
            octets = bytes.fromhex(value["address"])
            return network_text(IPv4Interface((int.from_bytes(octets), value["prefix_length"])))
        case "cidr6":
            octets = bytes.fromhex(value["address"])
            return network_text(IPv6Interface((int.from_bytes(octets), value["prefix_length"])))
        case "eui48" | "eui64":
            eui = EuiFormat(width=fmt)
            octets = bytes.fromhex(value)
            return _one([eui.write(octets), eui.write_int(int.from_bytes(octets))])
        case "punycode":
            return encode_punycode(value)
        case "uri-template-expansion":
            template = UriTemplateFormat.STANDARD.read(value["template"])
            return template.expand(_variables(value["variables"]))
    raise AssertionError(f"no value of {fmt}")


def _text_of(stated: Any) -> str:
    """A text of the suite: a string, or an array of code points where it holds a lone surrogate."""
    return stated if isinstance(stated, str) else "".join(map(chr, stated))


def _is_text(stated: Any) -> bool:
    # An array of code points holds a lone surrogate, and so is not empty: ``[]`` is an empty list.
    return isinstance(stated, str) or (
        len(stated) > 0 and all(type(item) is int for item in stated)
    )


def _variables(stated: dict[str, Any]) -> dict[str, Any]:
    """The variables as the library takes them: a map is a mapping, in the order it is stated."""
    made: dict[str, Any] = {}
    for name, value in stated.items():
        if _is_text(value):
            made[name] = _text_of(value)
        elif all(_is_text(item) for item in value):
            made[name] = [_text_of(item) for item in value]
        else:
            made[name] = {_text_of(key): _text_of(item) for key, item in value}
    return made


def _judge_accepted(case: Case, accepted: Accepted) -> list[str]:
    assert case.text is not None
    if case.format not in FORMATS or not FORMATS[case.format].writes:
        return []
    WRITTEN[case.id] += 1
    if case.format in _PLAIN:
        value = _PLAIN[case.format][1](case.text)
    else:
        value = format_of(case).try_read(case.text)
    if value is None:
        return ["written: the text is not read"]
    failures = [
        f"written: {written!a}, and not {accepted.written!a}"
        for written in _written(case, value)
        if written != accepted.written
    ]
    # The text written is read again, with no option, and is the same, with one hash.
    plain = _PLAIN[case.format][0] if case.format in _PLAIN else _FORMATS[case.format]().read
    try:
        reread = plain(accepted.written or "")
    except ValueError:
        return [*failures, "again: the written text is not read"]
    if value_of(case.format, reread) != value_of(case.format, value):
        failures.append(f"again: the written text is read as {reread!r}")
    return failures


@cache
def _limits() -> frozenset[str]:
    """
    The refusals that the hub's README lists under ``## The limits``: the first cell of each row of
    its table, between backquotes. A case refused for one passes only if the refusal is a limit
    error of that limit, with the case's index; any other, if it is a syntax error.
    """
    other = os.environ.get("LTR8_HUB_INTERNET")
    cases = ROOT / ".suite" / "cases" if other is None else Path(other) / "conformance" / "cases"
    lines = (cases / "README.md").read_text(encoding="utf-8").splitlines()
    start = lines.index("## The limits")
    names: set[str] = set()
    for line in lines[start + 1 :]:
        if line.startswith("## "):
            break
        found = re.match(r"\| `([A-Z_]+)` \| `[a-z0-9-]+` \| ", line)
        if found:
            names.add(found.group(1))
    assert names, "the README lists no limit"
    return frozenset(names)


def _expected(case: Case, start: int) -> tuple[object, ...]:
    match case.outcome:
        case Refused(reason, index):
            kind = "limit" if reason in _limits() else "refused"
            return (kind, reason, None if index is None else index + start)
        case Broken(constraint):
            # The suite names the option as the port takes it, and the port names it as a reason is.
            return ("broken", constraint.upper())
        case Accepted(value):
            return ("read", _frozen(value))
    raise AssertionError(f"{case.id} states no answer to a read")


def _frozen(value: Any) -> Any:
    if isinstance(value, dict):
        return tuple(sorted((name, _frozen(item)) for name, item in value.items()))
    if isinstance(value, list):
        return tuple(_frozen(item) for item in value)
    return value


def _answer(
    fmt: str, read: Read, text: str, pos: int, endpos: int, *, raising: bool = True
) -> tuple[object, ...]:
    syntax, constraint = _ERRORS[fmt]
    try:
        answer = read(text, pos, endpos)
    except PunycodeLimitError as error:
        return ("limit", error.limit, error.index)
    except InternetSyntaxError as error:
        if type(error) is not syntax:
            return ("raised", f"{type(error).__name__} is no {syntax.__name__}")
        return ("refused", error.reason, error.index)
    except InternetConstraintError as error:
        if type(error) is not constraint:
            return ("raised", f"{type(error).__name__} is no {constraint}")
        if error.constraint in ("MIN_LENGTH", "MAX_LENGTH"):
            # A length's refusal carries the count of the range beside its bound.
            count = code_point_length(text, pos, endpos)
            if getattr(error, "count", None) != count:
                return ("raised", f"a count of {getattr(error, 'count', None)}, not {count}")
        return ("broken", error.constraint)
    except Exception as error:  # whatever else is raised fails the case, and not the run
        return ("raised", repr(error))
    if answer is None and not raising:
        return ("read", None)
    if isinstance(answer, bool):
        return ("read", None) if not answer else ("valid",)
    try:
        return ("read", _frozen(value_of(fmt, answer)))
    except AssertionError as error:
        return ("raised", f"{type(answer).__name__} is of the wrong type: {error}")


# The suite, run once.


@dataclass
class Report:
    """What ``run_suite`` asked of a suite, and what it found."""

    files: int = 0
    cases: int = 0
    run: int = 0
    skipped: Counter[str] = field(default_factory=Counter)
    # The failures of each case that failed, by its id, and the faults of the suite.
    failed: dict[str, list[str]] = field(default_factory=dict)
    faults: list[str] = field(default_factory=list)
    by_file: dict[str, int] = field(default_factory=dict)

    @property
    def passed(self) -> int:
        return self.run - len(self.failed)


def run_suite(suite: Mapping[str, Family], declared: frozenset[str] = DECLARED) -> Report:
    """Asks every case of the suite that is not skipped, and reports. It raises nothing."""
    report = Report()
    for name, family in suite.items():
        report.faults += [f"{name or 'suite'}: {fault}" for fault in family.faults]
        if name:
            report.files += 1
            report.by_file[name] = len(family.cases)
        for case in family.cases:
            report.cases += 1
            marks = case.capabilities & declared
            if marks:
                report.skipped.update(marks)
                continue
            report.run += 1
            failures = _judge_case(case)
            if failures:
                report.failed[case.id] = failures
    return report


def _judge_case(case: Case) -> list[str]:
    try:
        return judge(case)
    except Exception as error:  # a case that raises fails, and the others are asked
        return [f"raised {error!r}"]


def load_suite(root: Path) -> dict[str, Family]:
    """The suite of the checkout at ``root``: fetched, and fetched at the commit it pins."""
    other = os.environ.get("LTR8_HUB_INTERNET")
    if other is not None:
        return read_suite(Path(other) / "conformance" / "cases", FORMATS)
    fetched = root / ".suite" / "PIN"
    pin = (root / "SUITE_PIN").read_text(encoding="ascii")
    if not fetched.is_file() or fetched.read_text(encoding="ascii") != pin:
        missing = "the suite is not fetched at the commit of SUITE_PIN: run scripts/fetch-suite.sh"
        return {"": Family(faults=[missing])}
    return read_suite(root / ".suite" / "cases", FORMATS)


@cache
def _suite() -> dict[str, Family]:
    return load_suite(ROOT)


def _cases() -> list[Case]:
    return [case for family in _suite().values() for case in family.cases]


@cache
def _report() -> Report:
    return run_suite(_suite())


@pytest.mark.parametrize("file", [*FAMILIES, ""], ids=lambda file: file or "suite")
def test_answers_every_case(file: str) -> None:
    family = _suite().get(file)
    assert family is not None, f"{file} is not in the suite"
    prefix = f"{file or 'suite'}: "
    failures = [fault for fault in _report().faults if fault.startswith(prefix)]
    for case in family.cases:
        if case.id in _report().failed:
            failures += [f"{case.id}: {failure}" for failure in _report().failed[case.id]]
    if failures:
        pytest.fail(f"{file}\n" + "\n".join(failures[:50]), pytrace=False)


def test_asks_every_case_there_is() -> None:
    report = _report()
    assert report.faults == []
    assert report.failed == {}
    assert report.by_file == FAMILIES
    assert report.files == len(FAMILIES) == 40
    assert report.cases == TOTAL == sum(FAMILIES.values())
    cases = _cases()
    assert Counter(case.format for case in cases) == FORMATS_OF_THE_SUITE
    marked = Counter(mark for case in cases for mark in case.capabilities)
    assert marked == CAPABILITIES
    assert marked.keys() >= DECLARED
    # The cases that mark a capability the port lacks are skipped, and no others.
    assert report.skipped == Counter(SKIPPED)
    assert not any(case.capabilities & DECLARED for case in cases)
    assert report.run == TOTAL == 8_662
    assert report.passed == report.run
    # Every case of octets is run, and every text case is asked as its octets too.
    assert sum("octets" in case.capabilities for case in cases) == 1_541
    assert {
        case.id
        for case in cases
        if case.text is not None
        and case.format in OCTET_FORMATS
        and lone_surrogate_index(case.text) is None
    } == ASKED_AS_OCTETS
    # The 15 cases of an option below 0 are run, and each is refused, as cases and not skips.
    below = [
        case
        for case in cases
        if any(type(number) is int and number < 0 for number in case.options.values())
    ]
    assert {case.id for case in below} == BELOW_ZERO
    assert all(isinstance(case.outcome, NoParser) for case in below)
    assert all(not case.capabilities & DECLARED for case in below)
    # The cases of a lone surrogate, of a prefix of a composite, of a text too long to be written
    # and of an expansion of a lone surrogate are run: a ``str`` holds each.
    run = [case for case in cases if not case.capabilities & DECLARED]
    for capability in ("lone_surrogates", "PREFIX_OF_COMPOSITE", "TOO_LONG", "NOT_UNICODE"):
        assert sum(capability in case.capabilities for case in run) == CAPABILITIES[capability]


def test_no_test_skips_and_one_that_does_fails(pytester: pytest.Pytester) -> None:
    # A check that the suite was fetched, made a skip, would pass where the suite is not there. The
    # conftest of the tests turns a skip into a failure, and this is seen in a run of its own.
    pytester.makeconftest((Path(__file__).parent / "conftest.py").read_text(encoding="utf-8"))
    pytester.makepyfile(
        """
        import pytest

        def test_skips():
            pytest.skip("not fetched")

        @pytest.mark.skip
        def test_is_marked():
            pass

        def test_passes():
            pass
        """
    )
    result = pytester.runpytest_inprocess()
    result.assert_outcomes(passed=1, failed=1, errors=1)
    assert "no test of this library is" in result.stdout.str()
    # And nothing in these tests asks for a skip.
    for path in sorted(Path(__file__).parent.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        asked = {
            node.attr if isinstance(node, ast.Attribute) else node.id
            for node in ast.walk(tree)
            if isinstance(node, ast.Attribute | ast.Name)
        }
        assert not asked & {"skip", "skipif", "importorskip", "xfail"}, path.name


def test_asks_the_writer_of_every_accepted_case_and_every_value() -> None:
    cases = [case for case in _cases() if not case.capabilities & DECLARED]
    WRITTEN.clear()
    accepted = [
        case for case in cases if isinstance(case.outcome, Accepted) and FORMATS[case.format].writes
    ]
    for case in accepted:
        assert isinstance(case.outcome, Accepted)
        assert _judge_accepted(case, case.outcome) == [], case.id
    assert Counter(case.format for case in accepted) == Counter(ACCEPTED)
    assert len(WRITTEN) == len(accepted) == sum(ACCEPTED.values())
    WRITTEN.clear()
    values = [case for case in cases if case.value is not None]
    for case in values:
        assert _judge_written_value(case) == [], case.id
    assert len(WRITTEN) == len(values) == VALUES_WRITTEN
    assert all(isinstance(case.outcome, Written | Refused) for case in values)


def test_the_pin_is_one_commit_and_the_suite_is_that_commit() -> None:
    pin = (ROOT / "SUITE_PIN").read_text(encoding="ascii")
    assert re.fullmatch("[0-9a-f]{40}\n", pin)
    if "LTR8_HUB_INTERNET" not in os.environ:
        assert (ROOT / ".suite" / "PIN").read_text(encoding="ascii") == pin


def test_a_suite_that_is_not_fetched_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("LTR8_HUB_INTERNET", raising=False)
    pin = "0" * 40 + "\n"
    (tmp_path / "SUITE_PIN").write_text(pin, encoding="ascii")
    nothing = load_suite(tmp_path)
    report = run_suite(nothing)
    assert report.faults == [
        "suite: the suite is not fetched at the commit of SUITE_PIN: run scripts/fetch-suite.sh"
    ]
    assert report.cases == 0
    # A suite of another commit is no better than none, though its files are there.
    (tmp_path / ".suite").mkdir()
    (tmp_path / ".suite" / "PIN").write_text("1" * 40 + "\n", encoding="ascii")
    assert load_suite(tmp_path).keys() == {""}
    # A suite of no file asks nothing and has no fault of its own: what refuses it is the counts of
    # the real suite, which ``test_asks_every_case_there_is`` holds.
    assert run_suite({}).faults == []
    assert run_suite({}).cases == 0


# Wrong answers planted in the cases that the real suite holds, and asked through ``run_suite``.


def _planted(case: Case) -> Report:
    """The case that is changed, run as the real suite is: by ``run_suite``, and alone."""
    return run_suite({"planted.json": Family(cases=[case])})


def _first_and_last(select: Callable[[Case], bool]) -> list[Case]:
    chosen = [case for case in _cases() if not case.capabilities & DECLARED and select(case)]
    assert chosen, "no case is of the kind"
    return [chosen[0], chosen[-1]]


def _fails(case: Case, wrong: Case) -> list[str]:
    """The wrong case alone fails, and the true one passes."""
    assert _report().failed.get(case.id) is None
    report = _planted(wrong)
    assert list(report.failed) == [case.id], (case.id, report.failed)
    return report.failed[case.id]


def _kind(kind: type, fmt: str, *, options: bool | None = None) -> Callable[[Case], bool]:
    def select(case: Case) -> bool:
        return (
            isinstance(case.outcome, kind)
            and case.format == fmt
            and (options is None or bool(case.options) is options)
            and case.value is None
        )

    return select


# The labels of a read's failure: of a text, and of octets, which a case of octets is asked alone.
READS = ("read:", "octets:")


def test_finds_a_wrong_reason_and_a_wrong_index_in_every_format() -> None:
    for fmt, form in FORMATS.items():
        if not form.reads:
            continue
        names = sorted(form.reasons)
        for case in _first_and_last(_kind(Refused, fmt, options=None)):
            assert isinstance(case.outcome, Refused)
            other = names[(names.index(case.outcome.reason) + 1) % len(names)]
            wrong = replace(case, outcome=Refused(other, case.outcome.index))
            assert any(line.startswith(READS) for line in _fails(case, wrong))
            index = case.outcome.index
            if index is not None:
                wrong = replace(case, outcome=Refused(case.outcome.reason, index + 1))
                assert any(line.startswith(READS) for line in _fails(case, wrong))
                wrong = replace(case, outcome=Refused(case.outcome.reason, None))
                assert any(line.startswith(READS) for line in _fails(case, wrong))


def test_finds_a_refusal_that_is_a_read_and_a_read_that_is_a_refusal() -> None:
    for fmt, form in FORMATS.items():
        if not form.reads:
            continue
        for case in _first_and_last(_kind(Accepted, fmt)):
            wrong = replace(case, outcome=Refused(sorted(form.reasons)[0], 0))
            lines = _fails(case, wrong)
            assert any(line.startswith((*READS, "try:", "valid:")) for line in lines)
        for case in _first_and_last(_kind(Refused, fmt)):
            assert isinstance(case.outcome, Refused)
            wrong = replace(case, outcome=Accepted(_a_value(fmt), "x"))
            assert any(line.startswith(READS) for line in _fails(case, wrong))


def _a_value(fmt: str) -> Any:
    return next(
        case.outcome.value
        for case in _cases()
        if case.format == fmt and isinstance(case.outcome, Accepted)
    )


def test_finds_a_wrong_member_of_a_value_and_a_wrong_written_text() -> None:
    for fmt, form in FORMATS.items():
        if not form.reads:
            continue
        for case in _first_and_last(_kind(Accepted, fmt)):
            assert isinstance(case.outcome, Accepted)
            stated = case.outcome.value
            if isinstance(stated, dict):
                for name, item in stated.items():
                    other = _other(item)
                    wrong = replace(case, outcome=Accepted(stated | {name: other}, "x"))
                    assert any(line.startswith("read:") for line in _fails(case, wrong))
            else:
                wrong = replace(case, outcome=Accepted(_other(stated), case.outcome.written))
                assert any(line.startswith("read:") for line in _fails(case, wrong))
            if form.writes:
                wrong = replace(case, outcome=Accepted(stated, "x" + (case.outcome.written or "")))
                assert any(line.startswith("written:") for line in _fails(case, wrong))


def _other(item: Any) -> Any:
    """Another value of the same kind."""
    if isinstance(item, bool):
        return not item
    if isinstance(item, int):
        return item + 1
    if isinstance(item, str):
        return item + "0"
    if isinstance(item, list):
        return [*item, "x"]
    if isinstance(item, dict):
        return {**item, "kind": "x"}
    raise AssertionError(f"no other of {item!r}")


def test_finds_a_wrong_constraint_and_an_option_that_makes_a_parser_that_should_not() -> None:
    broken_formats = {c.format for c in _cases() if isinstance(c.outcome, Broken)}
    for fmt in sorted(broken_formats):
        for case in _first_and_last(_kind(Broken, fmt)):
            assert isinstance(case.outcome, Broken)
            names = sorted(FORMATS[fmt].constraints - {case.outcome.constraint})
            other = names[0] if names else "other"

            wrong = replace(case, outcome=Broken(other))
            assert any(line.startswith("read:") for line in _fails(case, wrong))
    nothing = [case for case in _cases() if isinstance(case.outcome, NoParser)]
    assert nothing
    for case in (nothing[0], nothing[-1]):
        wrong = replace(case, options={})
        assert _fails(case, wrong) == ["options: the options make a parser"]


def test_finds_a_wrong_written_value_and_a_value_that_is_refused_or_written() -> None:
    values = [
        case for case in _cases() if case.value is not None and isinstance(case.outcome, Written)
    ]
    for case in (values[0], values[-1]):
        assert isinstance(case.outcome, Written)
        assert any(
            line.startswith("value:")
            for line in _fails(case, replace(case, outcome=Written(case.outcome.text + "x")))
        )
        assert any(
            line.startswith("value:")
            for line in _fails(case, replace(case, outcome=Refused("TOO_LONG", None)))
        )
    refused = [
        case for case in _cases() if case.value is not None and isinstance(case.outcome, Refused)
    ]
    for case in (refused[0], refused[-1]):
        assert any(
            line.startswith("value:") for line in _fails(case, replace(case, outcome=Written("x")))
        )
