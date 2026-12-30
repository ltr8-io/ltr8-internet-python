"""
ltr8-internet's adapter to the reader of its hub's suite (``tests/hub/``): the one place the
library's names meet the suite's. ``tests/test_hub_suite.py`` runs the shared tests through it.

Thirteen of the hub's seventeen formats are formats of the library, each made of a case's options.
The other four are asked of the module's functions, through an object of this adapter's that
makes no refusal of its own: ``cidr4`` and ``cidr6`` of ``parse_ipv4_network`` and its kin, which
keep the host bits a network format refuses and answer an ``IPv4Interface``; ``punycode`` of
``decode_punycode``, ``try_decode_punycode`` and ``encode_punycode``; and
``uri-template-expansion`` of ``UriTemplate.expand``, of the template ``UriTemplateFormat.STANDARD``
reads.
"""

import re
from collections.abc import Callable, Mapping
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

import ltr8.internet as package
from ltr8.internet import (
    AddressConstraintError,
    AddressSyntaxError,
    EuiFormat,
    EuiSyntaxError,
    HostFormat,
    HostName,
    HostNameFormat,
    HostPort,
    HostPortConstraintError,
    HostPortFormat,
    HostPortSyntaxError,
    HostSyntaxError,
    InternetTextError,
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
from tests.hub.suite import (
    Adapter,
    Calls,
    Case,
    Counts,
    FormatAdapter,
    Handed,
    Json,
    Listing,
    Options,
    PortRefusal,
    Read,
    Shape,
    Write,
    WriteText,
)

ROOT = Path(__file__).resolve().parent.parent
PIN = (ROOT / "SUITE_PIN").read_text(encoding="ascii").strip()
_LARGEST = 2**53 - 1
_END = 2**63 - 1


# ── the shapes of the README ─────────────────────────────────────────────────────────────────


def _int(value: Any) -> bool:
    return type(value) is int and abs(value) <= _LARGEST


def _bool(value: Any) -> bool:
    return type(value) is bool


def _text(value: Any) -> bool:
    return type(value) is str


def _texts(value: Any) -> bool:
    return type(value) is list and all(map(_text, value))


def _hex(size: int) -> Shape:
    pattern = re.compile(f"[0-9a-f]{{{size}}}")
    return lambda value: _text(value) and pattern.fullmatch(value) is not None


def _fields(required: Mapping[str, Shape], optional: Mapping[str, Shape] | None = None) -> Shape:
    optional = optional or {}

    def shape(value: Any) -> bool:
        if type(value) is not dict:
            return False
        keys = set(value)
        if not set(required) <= keys <= set(required) | set(optional):
            return False
        kinds = {**required, **optional}
        return all(kinds[name](item) for name, item in value.items())

    return shape


_NETWORK = _fields({"address": _text, "prefix_length": _int})


def _network(width: int) -> Shape:
    octets = _hex(2 * width)
    return lambda value: (
        _NETWORK(value) and octets(value["address"]) and 0 <= value["prefix_length"] <= 8 * width
    )


_NAME = _fields({"ascii": _text, "unicode": _text})


def _host(value: Any) -> bool:
    if type(value) is not dict:
        return False
    kind = value.get("kind")
    if kind == "name":
        return _fields({"kind": _text, "ascii": _text, "unicode": _text})(value)
    if kind in ("ipv4", "ipv6"):
        size = 8 if kind == "ipv4" else 32
        return _fields({"kind": _text, "octets": _hex(size)})(value)
    return False


_HOST_PORT = _fields({"host": _host}, {"port": lambda p: _int(p) and 0 <= p <= 65535})
_MAILBOX = _fields({"domain": _text, "local_part": _text})
_REFERENCE = _fields(
    {"path": _text, "relative": _bool},
    dict.fromkeys(("scheme", "userinfo", "host", "host_kind", "port", "query", "fragment"), _text),
)
_TEMPLATE = _fields({"level": _int, "variables": _texts})


def _variable(value: Any) -> bool:
    """A text; a list, an array of texts; or a map, an array of pairs of texts."""
    if _text(value):
        return True
    if type(value) is not list:
        return False
    return all(_text(item) for item in value) or all(
        type(item) is list and len(item) == 2 and all(map(_text, item)) for item in value
    )


def _expansion(value: Any) -> bool:
    return (
        _fields({"template": _text, "variables": lambda v: type(v) is dict})(value)
        and all(map(_text, value["variables"]))
        and all(map(_variable, value["variables"].values()))
    )


# ── the listings ─────────────────────────────────────────────────────────────────────────────

_ADDRESS_REASONS = dict.fromkeys(
    (
        "UNEXPECTED_CHARACTER",
        "UNEXPECTED_END",
        "LEADING_ZERO",
        "OCTET_ABOVE_255",
        "OCTET_COUNT",
        "GROUP_TOO_LONG",
        "GROUP_COUNT",
        "SECOND_COMPRESSION",
    ),
    True,
)
# ``ipv4`` gives only the first five.
_IPV4_REASONS = dict(list(_ADDRESS_REASONS.items())[:5])
_NETWORK_REASONS = dict.fromkeys(("SLASH", "PREFIX_LENGTH", "PREFIX_ABOVE_WIDTH", "ADDRESS"), True)
_EUI_REASONS = dict.fromkeys(("DIGIT", "SEPARATOR", "LENGTH"), True)
_NAME_REASONS = {
    **dict.fromkeys(
        (
            "EMPTY",
            "PERCENT_ENCODED",
            "TRAILING_DOT",
            "EMPTY_LABEL",
            "INTERNATIONALIZED_LABEL",
            "NOT_AN_A_LABEL",
            "LABEL_CHARACTER",
            "LABEL_HYPHEN",
            "RESERVED_HYPHENS",
            "NOT_NFC",
            "LEADING_COMBINING_MARK",
            "CHARACTER_NOT_PERMITTED",
            "LABEL_TOO_LONG",
            "LAST_LABEL_DIGIT",
            "BIDI_RULE",
        ),
        True,
    ),
    "NAME_TOO_LONG": False,
}
# ``host`` takes no option, so it never gives the reason of ``refuse_idn``.
_HOST_REASONS = {
    **{
        reason: placed
        for reason, placed in _NAME_REASONS.items()
        if reason != "INTERNATIONALIZED_LABEL"
    },
    **dict.fromkeys(("ZONE_IDENTIFIER", "NOT_IPV6", "NOT_IPV4"), True),
}
_HOST_PORT_REASONS = {
    **dict.fromkeys(
        ("UNCLOSED_IP_LITERAL", "AFTER_IP_LITERAL", "UNBRACKETED_IPV6", "HOST", "PORT"), True
    ),
    "HOST_TOO_LONG": False,
    "MISSING_PORT": True,
    "PORT_RANGE": True,
}
_MAILBOX_REASONS = {
    **dict.fromkeys(
        ("MISSING_AT", "SECOND_AT", "EMPTY_LOCAL_PART", "EMPTY_DOMAIN", "EMPTY_ATOM", "CHARACTER"),
        True,
    ),
    "LOCAL_PART_TOO_LONG": False,
    "DOMAIN": True,
    "DOMAIN_TOO_LONG": False,
}
_REFERENCE_REASONS = dict.fromkeys(
    (
        "CHARACTER",
        "PERCENT_ENCODING",
        "UNCLOSED_IP_LITERAL",
        "AFTER_IP_LITERAL",
        "IPV6_ADDRESS",
        "IP_FUTURE",
        "PORT",
        "COLON_IN_FIRST_SEGMENT",
        "MISSING_SCHEME",
        "FRAGMENT",
    ),
    True,
)
_URI_REASONS = {"NON_ASCII": True, **_REFERENCE_REASONS}
_IRI_REASONS = {**_REFERENCE_REASONS, "PRIVATE_USE": True, "NOT_UCSCHAR": True}
_TEMPLATE_REASONS = dict.fromkeys(
    (
        "LITERAL",
        "NOT_UCSCHAR",
        "PERCENT_ENCODING",
        "UNCLOSED_EXPRESSION",
        "RESERVED_OPERATOR",
        "VARIABLE_NAME",
        "MODIFIER",
    ),
    True,
)
_PUNYCODE_REASONS = dict.fromkeys(
    ("TOO_LONG", "NOT_BASIC", "DIGIT", "TRUNCATED", "OVERFLOW", "CODE_POINT"), True
)

_LISTS: dict[str, Shape] = {"within": _texts, "excluding": _texts}
_PREFIXES: dict[str, Shape] = {"min_prefix": _int, "max_prefix": _int}
_LENGTHS: dict[str, Shape] = {"min_length": _int, "max_length": _int}
_LENGTH_NAMES = frozenset(_LENGTHS)
_REFERENCE_OPTIONS: dict[str, Shape] = {
    **_LENGTHS,
    "refuse_relative": _bool,
    "schemes": _texts,
    "refuse_fragment": _bool,
}


def _address(octets: int, reasons: Mapping[str, bool]) -> Listing:
    return Listing(
        options=_LISTS,
        reasons=reasons,
        constraints=frozenset(_LISTS),
        value=_hex(2 * octets),
        writes=True,
        writes_value=True,
    )


def _networks(width: int, options: Mapping[str, Shape]) -> Listing:
    return Listing(
        options=options,
        reasons=_NETWORK_REASONS,
        constraints=frozenset(options) | ({"zero_host_bits"} if options else set()),
        value=_network(width),
        writes=True,
        writes_value=True,
    )


def _eui(octets: int) -> Listing:
    return Listing(
        options={},
        reasons=_EUI_REASONS,
        constraints=frozenset(),
        value=_hex(2 * octets),
        writes=True,
        writes_value=True,
    )


def _by_text(options: Mapping[str, Shape], reasons: Mapping[str, bool], value: Shape) -> Listing:
    """A format whose value is its text as given, written by the write of a text."""
    # The booleans narrow the grammar, and break no constraint.
    constraints = frozenset(options) - {
        "allow_dot_atom_domain",
        "allow_internationalized",
        "refuse_relative",
        "refuse_fragment",
    }
    return Listing(
        options=options,
        reasons=reasons,
        constraints=constraints,
        value=value,
        defaults=frozenset({"max_length"}) & frozenset(options),
        text_constraints=_LENGTH_NAMES,
        writes_by_text=True,
    )


LISTINGS: dict[str, Listing] = {
    "ipv4": _address(4, _IPV4_REASONS),
    "ipv6": _address(16, _ADDRESS_REASONS),
    "cidr4": _networks(4, {}),
    "cidr6": _networks(16, {}),
    "cidr4-network": _networks(4, _PREFIXES | _LISTS),
    "cidr6-network": _networks(16, _PREFIXES | _LISTS),
    "eui48": _eui(6),
    "eui64": _eui(8),
    "host-name": Listing(
        options={"refuse_idn": _bool},
        reasons=_NAME_REASONS,
        constraints=frozenset(),
        value=_NAME,
        writes=True,
        writes_value=True,
    ),
    "host": Listing(
        options={},
        reasons=_HOST_REASONS,
        constraints=frozenset(),
        value=_host,
        writes=True,
    ),
    "host-port": Listing(
        options={
            "refuse_idn": _bool,
            "refuse_no_port": _bool,
            "min_port": _int,
            "max_port": _int,
        },
        reasons=_HOST_PORT_REASONS,
        constraints=frozenset({"min_port", "max_port"}),
        value=_HOST_PORT,
        writes=True,
        writes_value=True,
    ),
    "mailbox": Listing(
        options={**_LENGTHS, "allow_dot_atom_domain": _bool, "allow_internationalized": _bool},
        reasons=_MAILBOX_REASONS,
        constraints=_LENGTH_NAMES,
        value=_MAILBOX,
        text_constraints=_LENGTH_NAMES,
        writes_by_text=True,
    ),
    "uri-reference": _by_text(_REFERENCE_OPTIONS, _URI_REASONS, _REFERENCE),
    "iri-reference": _by_text(_REFERENCE_OPTIONS, _IRI_REASONS, _REFERENCE),
    "uri-template": _by_text({**_LENGTHS, "max_level": _int}, _TEMPLATE_REASONS, _TEMPLATE),
    "punycode": Listing(
        options={},
        reasons=_PUNYCODE_REASONS,
        constraints=frozenset(),
        value=_text,
        writes=True,
        writes_value=True,
        writer_reasons=frozenset({"TOO_LONG", "CODE_POINT"}),
        limits=frozenset({"TOO_LONG"}),
    ),
    "uri-template-expansion": Listing(
        options={},
        reasons={},
        constraints=frozenset(),
        value=_expansion,
        writes_value=True,
        reads_text=False,
        writer_reasons=frozenset({"PREFIX_OF_COMPOSITE", "NOT_UNICODE"}),
    ),
}


# ── the values ───────────────────────────────────────────────────────────────────────────────

_WIDTHS = {
    "ipv4": 4,
    "ipv6": 16,
    "cidr4": 4,
    "cidr6": 16,
    "cidr4-network": 4,
    "cidr6-network": 16,
    "eui48": 6,
    "eui64": 8,
}
_COMPONENTS = ("scheme", "userinfo", "host", "host_kind", "port", "path", "query", "fragment")


def _exactly(value: Any, kind: type) -> None:
    if type(value) is not kind:
        raise AssertionError(f"a {type(value).__name__}, and not a {kind.__name__}")


def _address_fields(value: Any, kind: type) -> str:
    _exactly(value, kind)
    if kind is IPv6Address and value.scope_id is not None:
        raise AssertionError("an IPv6 address with a scope, which no value of the suite holds")
    return str(value.packed.hex())


def _name_fields(value: Any) -> dict[str, str]:
    _exactly(value, HostName)
    return {"ascii": value.ascii, "unicode": value.unicode}


def _host_fields(value: Any) -> dict[str, str]:
    if type(value) is HostName:
        return {"kind": "name", **_name_fields(value)}
    if type(value) is IPv4Address:
        return {"kind": "ipv4", "octets": _address_fields(value, IPv4Address)}
    if type(value) is IPv6Address:
        return {"kind": "ipv6", "octets": _address_fields(value, IPv6Address)}
    raise AssertionError(f"a {type(value).__name__}, which is no host")


def _host_port_fields(value: Any) -> dict[str, Any]:
    _exactly(value, HostPort)
    fields: dict[str, Any] = {"host": _host_fields(value.host)}
    if value.port is not None:
        if type(value.port) is not int:
            raise AssertionError(f"a port that is a {type(value.port).__name__}")
        fields["port"] = value.port
    return fields


def _reference_fields(value: Any) -> dict[str, Any]:
    _exactly(value, Iri)
    fields: dict[str, Any] = {"relative": value.is_relative}
    for name in _COMPONENTS:
        part = getattr(value, name)
        if part is not None:
            fields[name] = part
    return fields


def fields_of(kind: str) -> Callable[[Any], Json]:
    """The fields of the library's value as a case states them; an ``AssertionError`` of what is
    no value of the format."""

    def fields(value: Any) -> Json:
        match kind:
            case "ipv4":
                return _address_fields(value, IPv4Address)
            case "ipv6":
                return _address_fields(value, IPv6Address)
            case "cidr4" | "cidr6":
                _exactly(value, IPv4Interface if kind == "cidr4" else IPv6Interface)
                return {
                    "address": value.ip.packed.hex(),
                    "prefix_length": value.network.prefixlen,
                }
            case "cidr4-network" | "cidr6-network":
                _exactly(value, IPv4Network if kind == "cidr4-network" else IPv6Network)
                return {
                    "address": value.network_address.packed.hex(),
                    "prefix_length": value.prefixlen,
                }
            case "eui48" | "eui64":
                _exactly(value, bytes)
                if len(value) != _WIDTHS[kind]:
                    raise AssertionError(f"{len(value)} octets, and not {_WIDTHS[kind]}")
                return value.hex()
            case "host-name":
                return _name_fields(value)
            case "host":
                return _host_fields(value)
            case "host-port":
                return _host_port_fields(value)
            case "mailbox":
                _exactly(value, Mailbox)
                return {"domain": value.domain, "local_part": value.local_part}
            case "uri-reference" | "iri-reference":
                return _reference_fields(value)
            case "uri-template":
                _exactly(value, UriTemplate)
                _exactly(value.variables, tuple)
                return {"level": value.level, "variables": list(value.variables)}
            case "punycode":
                _exactly(value, str)
                return value
        raise AssertionError(f"no value of {kind}")

    return fields


def _bits(octets: str) -> int:
    return int.from_bytes(bytes.fromhex(octets))


def _name_of(fields: Mapping[str, Any]) -> HostName | None:
    """The library's name of the fields: the read of its ``unicode`` with no option, where that
    gives the same two forms. A ``HostName`` is made by a read alone."""
    name = HostNameFormat.STANDARD.try_read(fields["unicode"])
    stated = {"ascii": fields["ascii"], "unicode": fields["unicode"]}
    return None if name is None or _name_fields(name) != stated else name


def _host_of(fields: Mapping[str, Any]) -> Any:
    if fields["kind"] == "name":
        return _name_of(fields)
    octets = bytes.fromhex(fields["octets"])
    return IPv4Address(octets) if fields["kind"] == "ipv4" else IPv6Address(octets)


# The widest formats of a value that is its text: a text that one of them reads is one the
# library's value can hold, and so is written by the write of a value under a case's options.
_WIDEST: dict[str, Any] = {
    "mailbox": MailboxFormat(
        allow_dot_atom_domain=True, allow_internationalized=True, max_length=8192
    ),
    "uri-reference": IriFormat(max_length=65536),
    "iri-reference": IriFormat(max_length=65536),
    "uri-template": UriTemplateFormat(max_length=65536),
}


def value_of(kind: str) -> Callable[[Json], Any]:
    """The library's value of a case's ``value``, or of the text of a format whose value is its
    text: None where its type cannot hold it, a network with host bits, or a text that no reading
    of the library admits."""

    def value(fields: Json) -> Any:
        match kind:
            case "ipv4":
                return IPv4Address(bytes.fromhex(fields))
            case "ipv6":
                return IPv6Address(bytes.fromhex(fields))
            case "cidr4" | "cidr6":
                interface = IPv4Interface if kind == "cidr4" else IPv6Interface
                return interface((_bits(fields["address"]), fields["prefix_length"]))
            case "cidr4-network" | "cidr6-network":
                network = IPv4Network if kind == "cidr4-network" else IPv6Network
                try:
                    return network((_bits(fields["address"]), fields["prefix_length"]))
                except ValueError:
                    return None
            case "eui48" | "eui64":
                return bytes.fromhex(fields)
            case "host-name":
                return _name_of(fields)
            case "host":
                return _host_of(fields)
            case "host-port":
                host = _host_of(fields["host"])
                return None if host is None else HostPort(host, fields.get("port"))
            case "mailbox" | "uri-reference" | "iri-reference" | "uri-template":
                return _WIDEST[kind].try_read(fields)
            case "punycode":
                return fields
            case "uri-template-expansion":
                return (fields["template"], _variables(fields["variables"]))
        raise AssertionError(f"no value of {kind}")

    return value


def _variables(stated: Mapping[str, Any]) -> dict[str, Any]:
    """The variables as the library takes them: a text, a list of texts, or a map, a mapping in
    the order the case states its pairs. ``[]`` is undefined, which an empty list is."""
    made: dict[str, Any] = {}
    for name, value in stated.items():
        if type(value) is str:
            made[name] = value
        elif all(type(item) is str for item in value):
            made[name] = list(value)
        else:
            made[name] = dict(value)
    return made


# ── the reads ────────────────────────────────────────────────────────────────────────────────

_ANSWERED = object()


def _recording(*tags: str) -> Callable[[Calls], tuple[Any, ...]]:
    """The value functions of a read, one for each tag, each recording what it was handed."""

    def extra(calls: Calls) -> tuple[Any, ...]:
        def function(tag: str) -> Callable[..., object]:
            def value(*parts: Any) -> object:
                calls.append((tag, *parts))
                return _ANSWERED

            return value

        return tuple(function(tag) for tag in tags)

    return extra


def _octets_of(bits: Any, width: int) -> str:
    if type(bits) is not int:
        raise AssertionError(f"the value function was handed a {type(bits).__name__}")
    return bits.to_bytes(width).hex()


def _port_of(port: Any) -> dict[str, int]:
    if port is None:
        return {}
    if type(port) is not int:
        raise AssertionError(f"the port was handed as a {type(port).__name__}")
    return {"port": port}


def _from_parts(kind: str, call: tuple[Any, ...]) -> Json:
    """The fields of what a value function was handed, as a case states them."""
    tag, *parts = call
    match kind:
        case "ipv4" | "ipv6" | "eui48" | "eui64":
            (bits,) = parts
            return _octets_of(bits, _WIDTHS[kind])
        case "cidr4-network" | "cidr6-network":
            bits, length = parts
            return {"address": _octets_of(bits, _WIDTHS[kind]), "prefix_length": length}
        case "host-name":
            ascii_name, unicode_name = parts
            return {"ascii": ascii_name, "unicode": unicode_name}
        case "host" | "host-port":
            port = parts.pop() if kind == "host-port" else None
            if tag == "name":
                ascii_name, unicode_name = parts
                host: dict[str, Any] = {"kind": "name", "ascii": ascii_name}
                host["unicode"] = unicode_name
            else:
                (bits,) = parts
                host = {"kind": tag, "octets": _octets_of(bits, 4 if tag == "ipv4" else 16)}
            return host if kind == "host" else {"host": host, **_port_of(port)}
        case "mailbox":
            local, domain = parts
            return {"domain": domain, "local_part": local}
        case "uri-reference" | "iri-reference":
            fields: dict[str, Any] = {"relative": parts[0] is None}
            fields |= {n: p for n, p in zip(_COMPONENTS, parts, strict=True) if p is not None}
            return fields
        case "uri-template":
            level, names = parts
            _exactly(names, tuple)
            return {"level": level, "variables": list(names)}
    raise AssertionError(f"no value function of {kind}")


def _through_parts(kind: str) -> Callable[[Any, Calls], Json]:
    def answer(result: Any, calls: Calls) -> Json:
        if result is not _ANSWERED or len(calls) != 1:
            raise AssertionError(f"the value functions were called {len(calls)} times")
        return _from_parts(kind, calls[0])

    return answer


def _through_str(result: Any, calls: Calls) -> Json:
    if type(result) is not str:
        raise AssertionError(f"read_str answered a {type(result).__name__}")
    return result


def _as_given(accepted: Json, text: str) -> Json:
    return text


def _through_int(kind: str) -> Callable[[Any, Calls], Json]:
    def answer(result: Any, calls: Calls) -> Json:
        return _octets_of(result, _WIDTHS[kind])

    return answer


_TAGS = {
    "host": ("name", "ipv4", "ipv6"),
    "host-port": ("name", "ipv4", "ipv6"),
}

# What each value function is handed, the value alone, by the surface: a host's name its two
# spellings and an address its integer, with the port after either of a host and port.
# A host's name and a reference's path may be the whole text read: those values may be a text.
_HANDED = {
    "host": Handed((2, 1, 1), value_is_text=True),
    "host-port": Handed((3, 2, 2), value_is_text=True),
    "cidr4-network": Handed(2),
    "cidr6-network": Handed(2),
    "host-name": Handed(2, value_is_text=True),
    "mailbox": Handed(2),
    "uri-reference": Handed(len(_COMPONENTS), value_is_text=True),
    "iri-reference": Handed(len(_COMPONENTS), value_is_text=True),
    "uri-template": Handed(2),
}


def _reads(kind: str) -> tuple[Read, ...]:
    own = fields_of(kind)
    if kind in ("cidr4", "cidr6"):
        family = kind.removeprefix("cidr")
        return (
            Read(f"parse_ipv{family}_network", "raising", answer=lambda v, c: own(v)),
            Read(f"try_parse_ipv{family}_network", "quiet", answer=lambda v, c: own(v)),
            Read(f"is_ipv{family}_network", "whether"),
        )
    if kind == "punycode":
        return (
            Read("decode_punycode", "raising", answer=lambda v, c: own(v)),
            Read("try_decode_punycode", "quiet", answer=lambda v, c: own(v)),
        )
    if kind == "uri-template-expansion":
        return ()
    extra = _recording(*_TAGS.get(kind, ("value",)))
    handed = _HANDED.get(kind, Handed(1))
    reads = [
        Read("read", "raising", answer=lambda v, c: own(v)),
        Read("try_read", "quiet", answer=lambda v, c: own(v)),
        Read("is_valid", "whether"),
        Read("read_value", "raising", extra, answer=_through_parts(kind), handed=handed),
        Read("try_read_value", "quiet", extra, answer=_through_parts(kind), handed=handed),
        Read("read_str", "raising", answer=_through_str, expected=_as_given),
        Read("try_read_str", "quiet", answer=_through_str, expected=_as_given),
    ]
    if kind in ("eui48", "eui64"):
        reads += [
            Read("read_int", "raising", answer=_through_int(kind)),
            Read("try_read_int", "quiet", answer=_through_int(kind)),
        ]
    return tuple(reads)


# ── the writes ───────────────────────────────────────────────────────────────────────────────


def _held(fields: Json, value: Any) -> tuple[Any, ...] | None:
    return None if value is None else (value,)


def _writes(kind: str) -> tuple[Write, ...]:
    if kind in ("ipv4", "ipv6"):
        return (
            Write("write", _held, "is_writable"),
            Write("write_value", lambda f, v: (_bits(f),), "is_writable_value"),
        )
    if kind in ("cidr4-network", "cidr6-network"):
        return (
            Write("write", _held, "is_writable"),
            Write(
                "write_value",
                lambda f, v: (_bits(f["address"]), f["prefix_length"]),
                "is_writable_value",
            ),
        )
    if kind in ("eui48", "eui64"):
        return (
            Write("write", _held, "is_writable"),
            Write("write_int", lambda f, v: (_bits(f),), "is_writable_int"),
            Write("write_value", lambda f, v: (_bits(f),), "is_writable_value"),
        )
    if kind in ("cidr4", "cidr6"):
        return (Write("network_text", _held),)
    if kind == "punycode":
        return (Write("encode_punycode", _held),)
    if kind == "uri-template-expansion":
        return (Write("expand", lambda f, v: v),)
    if LISTINGS[kind].writes_by_text:
        # The value is its text: written by the write of a text, and by the write of the
        # library's value where a reading of the library holds the text as one. A value read
        # again is written as its own text, the text read.
        return (
            Write("write_str", lambda f, v: (f if type(f) is str else str(v),), "is_writable_str"),
            Write("write", _held, "is_writable"),
        )
    return (Write("write", _held, "is_writable"),)


def _spelling(kind: str) -> Callable[[Case, Json], str | None]:
    """The text a write would write, as the library spells it with no option on the value."""

    def spell(case: Case, fields: Json) -> str | None:
        value = value_of(kind)(fields)
        match kind:
            case "ipv4":
                return str(Ipv4AddressFormat.STANDARD.write(value))
            case "ipv6":
                return str(Ipv6AddressFormat.STANDARD.write(value))
            case "cidr4" | "cidr6":
                return str(network_text(value))
            case "cidr4-network" | "cidr6-network":
                width = _WIDTHS[kind]
                interface = IPv4Interface if width == 4 else IPv6Interface
                return str(
                    network_text(interface((_bits(fields["address"]), fields["prefix_length"])))
                )
            case "host-name":
                return str(fields["unicode"])
            case "host-port":
                if value is None:
                    return None
                return str(HostPortFormat.STANDARD.write(value))
        return None

    return spell


# ── the formats ──────────────────────────────────────────────────────────────────────────────


class PlainNetwork4:
    """The module's functions of an IPv4 network that keeps its host bits, as the reader asks a
    format, each by its own name. It is the adapter's, and makes no refusal of its own."""

    __slots__ = ()

    def parse_ipv4_network(self, text: Any, pos: int = 0, endpos: int = _END) -> Any:
        return parse_ipv4_network(text, pos, endpos)

    def try_parse_ipv4_network(self, text: Any, pos: int = 0, endpos: int = _END) -> Any:
        return try_parse_ipv4_network(text, pos, endpos)

    def is_ipv4_network(self, text: Any, pos: int = 0, endpos: int = _END) -> bool:
        return is_ipv4_network(text, pos, endpos)

    def network_text(self, network: Any) -> str:
        return network_text(network)


class PlainNetwork6:
    """The same, of IPv6."""

    __slots__ = ()

    def parse_ipv6_network(self, text: Any, pos: int = 0, endpos: int = _END) -> Any:
        return parse_ipv6_network(text, pos, endpos)

    def try_parse_ipv6_network(self, text: Any, pos: int = 0, endpos: int = _END) -> Any:
        return try_parse_ipv6_network(text, pos, endpos)

    def is_ipv6_network(self, text: Any, pos: int = 0, endpos: int = _END) -> bool:
        return is_ipv6_network(text, pos, endpos)

    def network_text(self, network: Any) -> str:
        return network_text(network)


class PlainPunycode:
    """The module's functions of Punycode, as the reader asks a format, each by its own name. It
    is the adapter's, and makes no refusal of its own."""

    __slots__ = ()

    def decode_punycode(self, text: Any, pos: int = 0, endpos: int = _END) -> Any:
        return decode_punycode(text, pos, endpos)

    def try_decode_punycode(self, text: Any, pos: int = 0, endpos: int = _END) -> Any:
        return try_decode_punycode(text, pos, endpos)

    def encode_punycode(self, text: Any) -> str:
        return encode_punycode(text)


class Expansion:
    """``UriTemplate.expand`` of the template ``UriTemplateFormat.STANDARD`` reads, as the reader
    asks a write. It is the adapter's, and makes no refusal of its own."""

    __slots__ = ()

    def expand(self, template: str, variables: Mapping[str, Any]) -> str:
        return UriTemplateFormat.STANDARD.read(template).expand(variables)


_FORMATS: dict[str, Any] = {
    "ipv4": Ipv4AddressFormat,
    "ipv6": Ipv6AddressFormat,
    "cidr4-network": Ipv4NetworkFormat,
    "cidr6-network": Ipv6NetworkFormat,
    "eui48": EuiFormat,
    "eui64": EuiFormat,
    "host-name": HostNameFormat,
    "host": HostFormat,
    "host-port": HostPortFormat,
    "mailbox": MailboxFormat,
    "uri-reference": IriFormat,
    "iri-reference": IriFormat,
    "uri-template": UriTemplateFormat,
}
# The option of the format's kind that each format of the hub binds.
_BOUND: dict[str, dict[str, str]] = {
    "eui48": {"width": "eui48"},
    "eui64": {"width": "eui64"},
    "uri-reference": {"grammar": "uri"},
    "iri-reference": {"grammar": "iri"},
}
_PLAIN: dict[str, tuple[str, Callable[[], Any]]] = {
    "cidr4": ("parse_ipv4_network", PlainNetwork4),
    "cidr6": ("parse_ipv6_network", PlainNetwork6),
    "punycode": ("decode_punycode", PlainPunycode),
    "uri-template-expansion": ("UriTemplate", Expansion),
}


def _maker(kind: str) -> Callable[[Options | None, Any], Any]:
    def make(options: Options | None, callers: Any) -> Any:
        if kind in _PLAIN:
            if options:
                raise TypeError(f"{kind} takes no option")
            return _PLAIN[kind][1]()
        given: dict[str, Any] = {**_BOUND.get(kind, {}), **(options or {})}
        if callers is not None:
            given |= {"read_refusal": callers.read, "write_refusal": callers.write}
        return _FORMATS[kind](**given)

    return make


def _handed(side: str, method: str, handed: Mapping[str, Any]) -> PortRefusal:
    """What the library handed the reader's caller refusal, as the reader holds a refusal."""
    if method == "syntax":
        return PortRefusal("syntax", handed["reason"], index=handed["index"])
    if method == "constraint":
        return PortRefusal("constraint", handed["constraint"])
    if method == "host_bits":
        return PortRefusal("constraint", "ZERO_HOST_BITS")
    if method == "bound":
        return PortRefusal("constraint", handed["constraint"], bound=handed["bound"])
    if method == "length":
        return PortRefusal(
            "constraint", handed["constraint"], count=handed["count"], bound=handed["bound"]
        )
    if method == "unwritable":
        return PortRefusal("unwritable", handed["reason"])
    raise AssertionError(f"no refusal of the library is handed to {method}")


_OPTION_NAMES = (
    "within",
    "excluding",
    "min_prefix",
    "max_prefix",
    "refuse_idn",
    "refuse_no_port",
    "min_port",
    "max_port",
    "allow_dot_atom_domain",
    "allow_internationalized",
    "min_length",
    "max_length",
    "schemes",
    "refuse_relative",
    "refuse_fragment",
    "max_level",
)
_STANDARD: dict[str, Any] = {
    "ipv4": Ipv4AddressFormat.STANDARD,
    "ipv6": Ipv6AddressFormat.STANDARD,
    "cidr4-network": Ipv4NetworkFormat.STANDARD,
    "cidr6-network": Ipv6NetworkFormat.STANDARD,
    "eui48": EuiFormat.STANDARD,
    "host-name": HostNameFormat.STANDARD,
    "host": HostFormat.STANDARD,
    "host-port": HostPortFormat.STANDARD,
    "mailbox": MailboxFormat.STANDARD,
    "iri-reference": IriFormat.STANDARD,
    "uri-template": UriTemplateFormat.STANDARD,
}


def _unasked(kind: str) -> dict[str, str]:
    if kind in _PLAIN:
        return {}
    factory = _FORMATS[kind]
    unasked = {
        name: "an option, held through the format the case's options make"
        for name in _OPTION_NAMES
        if hasattr(factory, name)
    }
    if kind in _BOUND:
        (bound,) = _BOUND[kind]
        unasked[bound] = f"the kind of format, bound to {_BOUND[kind][bound]} for {kind}"
    standard = (
        "asked as the format of no option, beside the one made of none"
        if kind in _STANDARD
        else f"the format of no option of another kind than {kind}'s, asked under that kind"
    )
    return unasked | {
        "STANDARD": standard,
        "DEFAULT_READ_REFUSAL": "the refusal a format made of no refusal raises, which is asked",
        "DEFAULT_WRITE_REFUSAL": "the same, of a write",
        "ReadRefusal": "the protocol of the reader's caller refusal of a read",
        "WriteRefusal": "the protocol of the reader's caller refusal of a write",
    }


# A host's kind, a name of the suite's for the form of the value, is no text a caller gave.
_HOST_KINDS = frozenset({"name", "ipv4", "ipv6"})
_KINDS = ("a host's kind, the suite's name of the form of its value", lambda s: s in _HOST_KINDS)


def _host_texts(case: Case, fields: Json) -> list[str]:
    """The strings of a host's value but its kind: a name's two forms, an address's octets."""
    host = fields.get("host", fields) if "kind" not in fields else fields
    return [v for k, v in host.items() if k != "kind" and type(v) is str]


def _other_family(case: Case) -> bool:
    """A case whose ``within`` or ``excluding`` names a network of the other family than its
    format's: one holding a ``:`` for ``ipv4`` or ``cidr4-network``, one holding none for
    ``ipv6`` or ``cidr6-network`` (The capabilities)."""
    v6 = {"ipv4": False, "cidr4-network": False, "ipv6": True, "cidr6-network": True}
    if case.format not in v6 or case.options is None:
        return False
    named = [n for k in ("within", "excluding") for n in case.options.get(k, ())]
    return any((":" in n) != v6[case.format] for n in named if type(n) is str)


def _classes(
    syntax: type[BaseException], constraint: type[BaseException] | None = None, **more: Any
) -> dict[str, type[BaseException]]:
    """The one class of each kind a format's own refusals are: its syntax and constraint classes
    as The formats name them, and a write's refusal an ``InternetTextError``."""
    out = {"syntax": syntax, "unwritable": InternetTextError, **more}
    return out if constraint is None else {**out, "constraint": constraint}


_CLASSES: dict[str, dict[str, type[BaseException]]] = {
    "ipv4": _classes(AddressSyntaxError, AddressConstraintError),
    "ipv6": _classes(AddressSyntaxError, AddressConstraintError),
    "cidr4-network": _classes(NetworkSyntaxError, NetworkConstraintError),
    "cidr6-network": _classes(NetworkSyntaxError, NetworkConstraintError),
    "cidr4": _classes(NetworkSyntaxError),
    "cidr6": _classes(NetworkSyntaxError),
    "eui48": _classes(EuiSyntaxError),
    "eui64": _classes(EuiSyntaxError),
    "host-name": _classes(HostSyntaxError),
    "host": _classes(HostSyntaxError),
    "host-port": _classes(HostPortSyntaxError, HostPortConstraintError),
    "mailbox": _classes(MailboxSyntaxError, MailboxConstraintError),
    "uri-reference": _classes(IriSyntaxError, IriConstraintError),
    "iri-reference": _classes(IriSyntaxError, IriConstraintError),
    "uri-template": _classes(UriTemplateSyntaxError, UriTemplateConstraintError),
    "uri-template-expansion": {
        "syntax": UriTemplateSyntaxError,
        "unwritable": UriTemplateExpansionError,
    },
    "punycode": _classes(PunycodeSyntaxError, limit=PunycodeLimitError),
}


def _input_parts(case: Case) -> list[str]:
    """A refusal holds nothing of the input, in every port, and no part of a URI or IRI
    reference (What a refusal holds): every part of it, named as the whole text, which the reader
    moves at once."""
    return [case.input] if case.input else []


def _no_figures(setting: Json, side: str, caller: bool) -> dict[str, Any]:
    """A refusal for a set of networks or of schemes carries no figure: the constraint alone."""
    return {}


_SET_FIGURES = {"within": _no_figures, "excluding": _no_figures, "schemes": _no_figures}


def _format(kind: str) -> FormatAdapter:
    plain = kind in _PLAIN
    factory = _PLAIN[kind][0] if plain else _FORMATS[kind].__name__
    by_text = LISTINGS[kind].writes_by_text
    return FormatAdapter(
        listing=LISTINGS[kind],
        factory=factory,
        make=_maker(kind),
        reads=_reads(kind),
        writes=_writes(kind),
        write_text=None if plain else WriteText("write_str", "is_writable_str"),
        standard=("STANDARD", _STANDARD[kind]) if kind in _STANDARD else None,
        protocols=None if plain else (_FORMATS[kind].ReadRefusal, _FORMATS[kind].WriteRefusal),
        handed=None if plain else _handed,
        options_refusal=(ValueError, TypeError),
        value=value_of(kind),
        fields=fields_of(kind),
        reads_octets=kind not in ("punycode", "uri-template", "uri-template-expansion"),
        spelling=None if by_text else _spelling(kind),
        value_texts=_host_texts if kind in ("host", "host-port") else None,
        aside=_KINDS if kind in ("host", "host-port") else None,
        unasked=_unasked(kind),
        # A write of Punycode past 256 code points raises the library's limit refusal, as the
        # hub's docs/surface.md names, for the writer's reason of the same name.
        writer_limits={"TOO_LONG": "TOO_LONG"} if kind == "punycode" else {},
        refusal_class=_CLASSES[kind],  # type: ignore[arg-type]
        hidden_parts=None if kind == "uri-template-expansion" else _input_parts,
        option_figures=_SET_FIGURES,
    )


def _refusal(thrown: BaseException) -> PortRefusal | None:
    """The library's refusal as the reader holds it."""
    if isinstance(thrown, _SYNTAX):
        return PortRefusal("syntax", thrown.reason, index=thrown.index)
    if isinstance(thrown, _CONSTRAINT):
        return PortRefusal(
            "constraint",
            thrown.constraint,
            count=getattr(thrown, "count", None),
            bound=getattr(thrown, "bound", None),
        )
    if isinstance(thrown, PunycodeLimitError):
        return PortRefusal("limit", thrown.limit, index=thrown.index, bound=thrown.bound)
    if isinstance(thrown, InternetTextError):
        return PortRefusal("unwritable", thrown.reason)
    if isinstance(thrown, UriTemplateExpansionError):
        # The index of the variable's name in the template, which no case states.
        return PortRefusal("unwritable", thrown.reason, index=thrown.index)
    return None


_SYNTAX = (
    AddressSyntaxError,
    NetworkSyntaxError,
    EuiSyntaxError,
    HostSyntaxError,
    HostPortSyntaxError,
    MailboxSyntaxError,
    IriSyntaxError,
    UriTemplateSyntaxError,
    PunycodeSyntaxError,
)
_CONSTRAINT = (
    AddressConstraintError,
    NetworkConstraintError,
    HostPortConstraintError,
    MailboxConstraintError,
    IriConstraintError,
    UriTemplateConstraintError,
)


ADAPTER = Adapter(
    hub="ltr8-internet",
    pin=PIN,
    root=ROOT,
    formats={kind: _format(kind) for kind in LISTINGS},
    # The newest version the hub's README states its answers of a name for, in its table of a
    # floor and a ceiling (The Unicode version).
    unicode_ceiling="15.1",
    # The figures at the pin: the cases judged, and each entry point's questions over them.
    counts=Counts(
        run=9_493,
        skipped={},
        asked={
            "HostPortFormat": 6,
            "HostPortFormat with the reader's refusals": 6,
            "Ipv4AddressFormat": 11,
            "Ipv4AddressFormat with the reader's refusals": 11,
            "Ipv4NetworkFormat": 16,
            "Ipv4NetworkFormat with the reader's refusals": 16,
            "Ipv6AddressFormat": 6,
            "Ipv6AddressFormat with the reader's refusals": 6,
            "Ipv6NetworkFormat": 12,
            "Ipv6NetworkFormat with the reader's refusals": 12,
            "IriFormat": 16,
            "IriFormat with the reader's refusals": 16,
            "MailboxFormat": 12,
            "MailboxFormat with the reader's refusals": 12,
            "UriTemplateFormat": 10,
            "UriTemplateFormat with the reader's refusals": 10,
            "by EuiFormat": 54_489,
            "by EuiFormat with the reader's refusals": 54_489,
            "by HostFormat": 24_930,
            "by HostFormat with the reader's refusals": 24_930,
            "by HostNameFormat": 115_562,
            "by HostNameFormat with the reader's refusals": 115_562,
            "by HostPortFormat": 59_010,
            "by HostPortFormat with the reader's refusals": 59_010,
            "by Ipv4AddressFormat": 39_217,
            "by Ipv4AddressFormat with the reader's refusals": 39_217,
            "by Ipv4NetworkFormat": 12_753,
            "by Ipv4NetworkFormat with the reader's refusals": 12_753,
            "by Ipv6AddressFormat": 41_387,
            "by Ipv6AddressFormat with the reader's refusals": 41_387,
            "by Ipv6NetworkFormat": 7_753,
            "by Ipv6NetworkFormat with the reader's refusals": 7_753,
            "by IriFormat": 196_298,
            "by IriFormat with the reader's refusals": 196_298,
            "by MailboxFormat": 84_508,
            "by MailboxFormat with the reader's refusals": 84_508,
            "by STANDARD": 397_977,
            "by UriTemplate": 667,
            "by UriTemplateFormat": 38_136,
            "by UriTemplateFormat with the reader's refusals": 38_136,
            "by decode_punycode": 1_764,
            "by parse_ipv4_network": 7_686,
            "by parse_ipv6_network": 5_711,
            "decode_punycode(a range of a str in its own characters)": 161,
            "decode_punycode(a range of a str)": 162,
            "decode_punycode(a range of a str beside lone surrogates)": 162,
            "decode_punycode(str)": 162,
            "decode_punycode(a str whose methods lie)": 162,
            "encode_punycode": 146,
            "expand": 667,
            "is_ipv4_network(a bytes whose methods lie)": 199,
            "is_ipv4_network(a memoryview of a part)": 199,
            "is_ipv4_network(a range of a bytearray)": 199,
            "is_ipv4_network(a range of a memoryview)": 199,
            "is_ipv4_network(a range of a str in its own characters)": 149,
            "is_ipv4_network(a range of a str)": 150,
            "is_ipv4_network(a range of a str beside lone surrogates)": 150,
            "is_ipv4_network(a range of bytes in its own characters)": 198,
            "is_ipv4_network(a range of bytes)": 199,
            "is_ipv4_network(bytearray)": 199,
            "is_ipv4_network(bytes)": 199,
            "is_ipv4_network(memoryview)": 199,
            "is_ipv4_network(str)": 150,
            "is_ipv4_network(a str whose methods lie)": 150,
            "is_ipv6_network(a bytes whose methods lie)": 149,
            "is_ipv6_network(a memoryview of a part)": 149,
            "is_ipv6_network(a range of a bytearray)": 149,
            "is_ipv6_network(a range of a memoryview)": 149,
            "is_ipv6_network(a range of a str in its own characters)": 110,
            "is_ipv6_network(a range of a str)": 111,
            "is_ipv6_network(a range of a str beside lone surrogates)": 111,
            "is_ipv6_network(a range of bytes in its own characters)": 148,
            "is_ipv6_network(a range of bytes)": 149,
            "is_ipv6_network(bytearray)": 149,
            "is_ipv6_network(bytes)": 149,
            "is_ipv6_network(memoryview)": 149,
            "is_ipv6_network(str)": 111,
            "is_ipv6_network(a str whose methods lie)": 111,
            "is_valid(a bytes whose methods lie)": 17_154,
            "is_valid(a memoryview of a part)": 17_154,
            "is_valid(a range of a bytearray)": 17_154,
            "is_valid(a range of a memoryview)": 17_154,
            "is_valid(a range of a str in its own characters)": 16_008,
            "is_valid(a range of a str)": 16_152,
            "is_valid(a range of a str beside lone surrogates)": 16_152,
            "is_valid(a range of bytes in its own characters)": 17_031,
            "is_valid(a range of bytes)": 17_154,
            "is_valid(bytearray)": 17_154,
            "is_valid(bytes)": 17_154,
            "is_valid(memoryview)": 17_154,
            "is_valid(str)": 16_152,
            "is_valid(a str whose methods lie)": 16_152,
            "is_writable": 8_491,
            "is_writable again": 542,
            "is_writable_int": 103,
            "is_writable_str": 24_371,
            "is_writable_str again": 156,
            "is_writable_value": 1_817,
            "is_writable_value again": 318,
            "network_text": 98,
            "parse_ipv4_network(a bytes whose methods lie)": 199,
            "parse_ipv4_network(a memoryview of a part)": 199,
            "parse_ipv4_network(a range of a bytearray)": 199,
            "parse_ipv4_network(a range of a memoryview)": 199,
            "parse_ipv4_network(a range of a str in its own characters)": 149,
            "parse_ipv4_network(a range of a str)": 150,
            "parse_ipv4_network(a range of a str beside lone surrogates)": 150,
            "parse_ipv4_network(a range of bytes in its own characters)": 198,
            "parse_ipv4_network(a range of bytes)": 199,
            "parse_ipv4_network(bytearray)": 199,
            "parse_ipv4_network(bytes)": 199,
            "parse_ipv4_network(memoryview)": 199,
            "parse_ipv4_network(str)": 150,
            "parse_ipv4_network(a str whose methods lie)": 150,
            "parse_ipv6_network(a bytes whose methods lie)": 149,
            "parse_ipv6_network(a memoryview of a part)": 149,
            "parse_ipv6_network(a range of a bytearray)": 149,
            "parse_ipv6_network(a range of a memoryview)": 149,
            "parse_ipv6_network(a range of a str in its own characters)": 110,
            "parse_ipv6_network(a range of a str)": 111,
            "parse_ipv6_network(a range of a str beside lone surrogates)": 111,
            "parse_ipv6_network(a range of bytes in its own characters)": 148,
            "parse_ipv6_network(a range of bytes)": 149,
            "parse_ipv6_network(bytearray)": 149,
            "parse_ipv6_network(bytes)": 149,
            "parse_ipv6_network(memoryview)": 149,
            "parse_ipv6_network(str)": 111,
            "parse_ipv6_network(a str whose methods lie)": 111,
            "read again": 289,
            "read again, nothing read": 18,
            "read back": 1_079,
            "read(a bytes whose methods lie)": 17_154,
            "read(a memoryview of a part)": 17_154,
            "read(a range of a bytearray)": 17_154,
            "read(a range of a memoryview)": 17_154,
            "read(a range of a str in its own characters)": 16_008,
            "read(a range of a str)": 16_152,
            "read(a range of a str beside lone surrogates)": 16_152,
            "read(a range of bytes in its own characters)": 17_031,
            "read(a range of bytes)": 17_154,
            "read(bytearray)": 17_154,
            "read(bytes)": 17_154,
            "read(memoryview)": 17_154,
            "read(str)": 16_152,
            "read(a str whose methods lie)": 16_152,
            "read_int(a bytes whose methods lie)": 1_171,
            "read_int(a memoryview of a part)": 1_171,
            "read_int(a range of a bytearray)": 1_171,
            "read_int(a range of a memoryview)": 1_171,
            "read_int(a range of a str in its own characters)": 917,
            "read_int(a range of a str)": 928,
            "read_int(a range of a str beside lone surrogates)": 928,
            "read_int(a range of bytes in its own characters)": 1_160,
            "read_int(a range of bytes)": 1_171,
            "read_int(bytearray)": 1_171,
            "read_int(bytes)": 1_171,
            "read_int(memoryview)": 1_171,
            "read_int(str)": 928,
            "read_int(a str whose methods lie)": 928,
            "read_str(a bytes whose methods lie)": 17_154,
            "read_str(a memoryview of a part)": 17_154,
            "read_str(a range of a bytearray)": 17_154,
            "read_str(a range of a memoryview)": 17_154,
            "read_str(a range of a str in its own characters)": 16_008,
            "read_str(a range of a str)": 16_152,
            "read_str(a range of a str beside lone surrogates)": 16_152,
            "read_str(a range of bytes in its own characters)": 17_031,
            "read_str(a range of bytes)": 17_154,
            "read_str(bytearray)": 17_154,
            "read_str(bytes)": 17_154,
            "read_str(memoryview)": 17_154,
            "read_str(str)": 16_152,
            "read_str(a str whose methods lie)": 16_152,
            "read_value(a bytes whose methods lie)": 17_154,
            "read_value(a memoryview of a part)": 17_154,
            "read_value(a range of a bytearray)": 17_154,
            "read_value(a range of a memoryview)": 17_154,
            "read_value(a range of a str in its own characters)": 16_008,
            "read_value(a range of a str)": 16_152,
            "read_value(a range of a str beside lone surrogates)": 16_152,
            "read_value(a range of bytes in its own characters)": 17_031,
            "read_value(a range of bytes)": 17_154,
            "read_value(bytearray)": 17_154,
            "read_value(bytes)": 17_154,
            "read_value(memoryview)": 17_154,
            "read_value(str)": 16_152,
            "read_value(a str whose methods lie)": 16_152,
            "try_decode_punycode(a range of a str in its own characters)": 161,
            "try_decode_punycode(a range of a str)": 162,
            "try_decode_punycode(a range of a str beside lone surrogates)": 162,
            "try_decode_punycode(str)": 162,
            "try_decode_punycode(a str whose methods lie)": 162,
            "try_parse_ipv4_network(a bytes whose methods lie)": 199,
            "try_parse_ipv4_network(a memoryview of a part)": 199,
            "try_parse_ipv4_network(a range of a bytearray)": 199,
            "try_parse_ipv4_network(a range of a memoryview)": 199,
            "try_parse_ipv4_network(a range of a str in its own characters)": 149,
            "try_parse_ipv4_network(a range of a str)": 150,
            "try_parse_ipv4_network(a range of a str beside lone surrogates)": 150,
            "try_parse_ipv4_network(a range of bytes in its own characters)": 198,
            "try_parse_ipv4_network(a range of bytes)": 199,
            "try_parse_ipv4_network(bytearray)": 199,
            "try_parse_ipv4_network(bytes)": 199,
            "try_parse_ipv4_network(memoryview)": 199,
            "try_parse_ipv4_network(str)": 150,
            "try_parse_ipv4_network(a str whose methods lie)": 150,
            "try_parse_ipv6_network(a bytes whose methods lie)": 149,
            "try_parse_ipv6_network(a memoryview of a part)": 149,
            "try_parse_ipv6_network(a range of a bytearray)": 149,
            "try_parse_ipv6_network(a range of a memoryview)": 149,
            "try_parse_ipv6_network(a range of a str in its own characters)": 110,
            "try_parse_ipv6_network(a range of a str)": 111,
            "try_parse_ipv6_network(a range of a str beside lone surrogates)": 111,
            "try_parse_ipv6_network(a range of bytes in its own characters)": 148,
            "try_parse_ipv6_network(a range of bytes)": 149,
            "try_parse_ipv6_network(bytearray)": 149,
            "try_parse_ipv6_network(bytes)": 149,
            "try_parse_ipv6_network(memoryview)": 149,
            "try_parse_ipv6_network(str)": 111,
            "try_parse_ipv6_network(a str whose methods lie)": 111,
            "try_read(a bytes whose methods lie)": 17_154,
            "try_read(a memoryview of a part)": 17_154,
            "try_read(a range of a bytearray)": 17_154,
            "try_read(a range of a memoryview)": 17_154,
            "try_read(a range of a str in its own characters)": 16_008,
            "try_read(a range of a str)": 16_152,
            "try_read(a range of a str beside lone surrogates)": 16_152,
            "try_read(a range of bytes in its own characters)": 17_031,
            "try_read(a range of bytes)": 17_154,
            "try_read(bytearray)": 17_154,
            "try_read(bytes)": 17_154,
            "try_read(memoryview)": 17_154,
            "try_read(str)": 16_152,
            "try_read(a str whose methods lie)": 16_152,
            "try_read_int(a bytes whose methods lie)": 1_171,
            "try_read_int(a memoryview of a part)": 1_171,
            "try_read_int(a range of a bytearray)": 1_171,
            "try_read_int(a range of a memoryview)": 1_171,
            "try_read_int(a range of a str in its own characters)": 917,
            "try_read_int(a range of a str)": 928,
            "try_read_int(a range of a str beside lone surrogates)": 928,
            "try_read_int(a range of bytes in its own characters)": 1_160,
            "try_read_int(a range of bytes)": 1_171,
            "try_read_int(bytearray)": 1_171,
            "try_read_int(bytes)": 1_171,
            "try_read_int(memoryview)": 1_171,
            "try_read_int(str)": 928,
            "try_read_int(a str whose methods lie)": 928,
            "try_read_str(a bytes whose methods lie)": 17_154,
            "try_read_str(a memoryview of a part)": 17_154,
            "try_read_str(a range of a bytearray)": 17_154,
            "try_read_str(a range of a memoryview)": 17_154,
            "try_read_str(a range of a str in its own characters)": 16_008,
            "try_read_str(a range of a str)": 16_152,
            "try_read_str(a range of a str beside lone surrogates)": 16_152,
            "try_read_str(a range of bytes in its own characters)": 17_031,
            "try_read_str(a range of bytes)": 17_154,
            "try_read_str(bytearray)": 17_154,
            "try_read_str(bytes)": 17_154,
            "try_read_str(memoryview)": 17_154,
            "try_read_str(str)": 16_152,
            "try_read_str(a str whose methods lie)": 16_152,
            "try_read_value(a bytes whose methods lie)": 17_154,
            "try_read_value(a memoryview of a part)": 17_154,
            "try_read_value(a range of a bytearray)": 17_154,
            "try_read_value(a range of a memoryview)": 17_154,
            "try_read_value(a range of a str in its own characters)": 16_008,
            "try_read_value(a range of a str)": 16_152,
            "try_read_value(a range of a str beside lone surrogates)": 16_152,
            "try_read_value(a range of bytes in its own characters)": 17_031,
            "try_read_value(a range of bytes)": 17_154,
            "try_read_value(bytearray)": 17_154,
            "try_read_value(bytes)": 17_154,
            "try_read_value(memoryview)": 17_154,
            "try_read_value(str)": 16_152,
            "try_read_value(a str whose methods lie)": 16_152,
            "write": 8_491,
            "write again": 542,
            "write_int": 103,
            "write_str": 24_371,
            "write_str again": 156,
            "write_value": 1_817,
            "write_value again": 318,
        },
    ),
    package=package,
    set_aside={
        **dict.fromkeys(
            (
                "AddressReason",
                "EuiReason",
                "HostReason",
                "HostPortReason",
                "IriReason",
                "MailboxReason",
                "NetworkReason",
                "PunycodeReason",
                "UriTemplateReason",
            ),
            "a type of the names a syntax refusal holds",
        ),
        "Constraint": "a type of the names a constraint refusal holds",
        "PunycodeLimit": "a type of the names a limit refusal holds",
        "InternetTextReason": "a type of the names an unwritable refusal holds",
        "ExpansionReason": "a type of the names an expansion's refusal holds",
        "Octets": "a type of the octets a read takes, each of which the reader gives",
        "Host": "a type of a host's value, a HostName or an address",
        **dict.fromkeys(
            (
                "AddressParserError",
                "NetworkParserError",
                "HostParserError",
                "HostPortParserError",
                "IriParserError",
                "MailboxParserError",
                "UriTemplateParserError",
                "PunycodeError",
            ),
            "the base of one format's refusals",
        ),
        "InternetError": "the base of every refusal of the library",
        "InternetSyntaxError": "the base of the syntax refusals",
        "InternetConstraintError": "the base of the constraint refusals",
        "HostName": "a value the reader makes of a case's fields and holds a read to",
        "HostPort": "the same",
        "Iri": "the same",
        "Mailbox": "the same",
        "address_text": "an address's own text, held to no format, which A write says no case asks",
        "idna_property": "a property of IDNA2008 of one code point, which no case states",
        "idna_character_violation": "an IDNA2008 check of one label, which no case states",
        "idna_has_right_to_left": "the same",
        "idna_bidi_violation": "the same",
    },
    refusal_classes={
        "syntax": _SYNTAX,
        "constraint": _CONSTRAINT,
        "limit": (PunycodeLimitError,),
        "unwritable": (InternetTextError, UriTemplateExpansionError),
    },
    refusal=_refusal,
    refusal_fields={
        "reason": "name",
        "constraint": "name",
        "limit": "name",
        "index": "figure",
        "count": "figure",
        "bound": "bound",
    },
    own={"other_family_network": _other_family},
    untabled={"constraint zero_host_bits": "The options"},
    uncased={
        "host": dict.fromkeys(
            ("BIDI_RULE", "LEADING_COMBINING_MARK", "NAME_TOO_LONG", "NOT_AN_A_LABEL"),
            "a host reads a name as host-name does, whose cases state it",
        ),
    },
    # The README's sections the reader does not read by their headings: what each asks.
    sections={
        "What a refusal holds": "the contract's rule, which the reader holds of every refusal",
        "The formats": (
            "its table of the formats, read for their names and held to the listing; the index of"
            " an expansion's refusal, which the hub says no case states, is held by"
            " test_library.py::test_expansion_is_of_the_values_the_caller_gives"
        ),
        "A write": "the writes of each format, asked through each case's value and text written",
        "The length of a text": (
            "the options of a length, asked through each case that sets them; a limit of n code"
            " points answered from at most 4n octets, which no case asks, is held by"
            " test_library.py::test_octets_past_four_times_the_bound_are_refused_before_they_are"
            "_decoded"
        ),
        "The reasons": "the reasons, read and held to the listing",
        "The options": "its table of the options, read and held to the listing",
        "The choices": "the choices within families, asked through their cases",
        "The Unicode version": "the host's own version, asked through every case of a name",
        "Disputed cases": "no case is disputed, and the reader reads none",
        "The tools": "the hub's tools, of which the shared tests run the plants",
    },
)
