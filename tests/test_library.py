"""What no case of the suite states: the surface, the values, the options, and what a read does."""

import ast
import importlib
import inspect
import ipaddress
import pickle
import sys
import tracemalloc
import typing
import unicodedata
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from ltr8.unicode_identifier import script_of

import ltr8.internet as library
from ltr8.internet import (
    HostName,
    HostNameParser,
    HostPort,
    HostPortParser,
    InternetConstraintError,
    InternetError,
    InternetSyntaxError,
    Iri,
    IriParser,
    Mailbox,
    MailboxParser,
    UriParser,
    UriTemplate,
    UriTemplateExpansionError,
    UriTemplateParser,
    address_text,
    host_text,
    idna_bidi_violation,
    idna_character_violation,
    idna_has_right_to_left,
    idna_property,
    is_ipv4,
    parse_host,
    parse_ipv4,
    parse_ipv4_network,
    parse_ipv6,
    parse_ipv6_network,
    parse_uri,
    try_parse_ipv4,
    try_parse_ipv6,
    try_parse_ipv6_network,
)

SRC = Path(__file__).resolve().parent.parent / "src" / "ltr8" / "internet"
# Aliases of types, which are no class and have no module of their own.
TYPES = {"Host", "Constraint", "PunycodeLimit"} | {
    n for n in library.__all__ if n.endswith("Reason")
}
PUBLIC = [(name, getattr(library, name)) for name in library.__all__]


def test_the_surface_is_what_all_names() -> None:
    assert library.__all__ == sorted(library.__all__)
    assert len(set(library.__all__)) == len(library.__all__) == 96
    for name, thing in PUBLIC:
        if name not in TYPES:
            assert thing.__module__ == "ltr8.internet", name
        assert not name.startswith("_")
    # Nothing else of the package is public: a name without an underscore that is not in __all__.
    public = {name for name in dir(library) if not name.startswith("_")}
    assert public == set(library.__all__)


# The public members of each public class, held exactly: a member added or lost is seen here, and
# a caller's code is written against these names. An exception's are those of an instance.
_P = ("is_valid", "parse", "try_parse")
_OPTIONS = ("excluding", "within")
MEMBERS: dict[str, tuple[str, ...]] = {
    "HostName": ("ascii", "unicode", *_P),
    "HostNameParser": ("allow_idn", "violation", *_P),
    "HostPort": ("host", "port", *_P),
    "HostPortParser": (
        "allow_idn",
        "allow_no_port",
        "max_port",
        "min_port",
        "violation",
        *_P,
    ),
    "IPv4AddressParser": (*_OPTIONS, "violation", *_P),
    "IPv6AddressParser": (*_OPTIONS, "violation", *_P),
    "IPv4NetworkParser": (*_OPTIONS, "max_prefix", "min_prefix", "violation", *_P),
    "IPv6NetworkParser": (*_OPTIONS, "max_prefix", "min_prefix", "violation", *_P),
    "Iri": (
        "fragment",
        "host",
        "host_kind",
        "is_relative",
        "path",
        "port",
        "query",
        "scheme",
        "userinfo",
    ),
    "IriParser": (
        "allow_fragment",
        "allow_relative",
        "max_length",
        "min_length",
        "schemes",
        "violation",
        *_P,
    ),
    "UriParser": (
        "allow_fragment",
        "allow_relative",
        "max_length",
        "min_length",
        "schemes",
        "violation",
        *_P,
    ),
    "Mailbox": ("domain", "local_part", *_P),
    "MailboxParser": (
        "allow_dot_atom_domain",
        "allow_internationalized",
        "max_length",
        "min_length",
        "violation",
        *_P,
    ),
    "UriTemplate": ("expand", "level", "variables", *_P),
    "UriTemplateParser": ("max_length", "max_level", "min_length", "violation", *_P),
}


def test_each_public_class_has_exactly_its_public_members() -> None:
    classes = {name for name, thing in PUBLIC if inspect.isclass(thing)}
    errors = {name for name in classes if name.endswith("Error")}
    assert classes - errors == set(MEMBERS)
    for name in sorted(MEMBERS):
        found = {
            member
            for member in dir(getattr(library, name))
            if not member.startswith("_") and member not in dir(Exception)
        }
        assert found == set(MEMBERS[name]), name
        assert tuple(sorted(MEMBERS[name])) == tuple(sorted(set(MEMBERS[name]))), name
    for name in sorted(errors):
        assert not {m for m in dir(getattr(library, name)) if not m.startswith("_")} - set(
            dir(Exception)
        ), name


def test_a_refusal_has_exactly_its_public_attributes() -> None:
    def attributes(error: Exception) -> set[str]:
        return {m for m in dir(error) if not m.startswith("_") and m not in dir(Exception)}

    with pytest.raises(library.InternetSyntaxError) as syntax:
        library.parse_ipv4("x")
    assert attributes(syntax.value) == {"index", "reason"}
    with pytest.raises(library.InternetConstraintError) as constraint:
        library.UriParser(max_length=1).parse("ab")
    assert attributes(constraint.value) == {"bound", "constraint"}
    with pytest.raises(library.PunycodeLimitError) as limit:
        library.decode_punycode("a" * 257)
    assert attributes(limit.value) == {"bound", "index", "limit"}
    with pytest.raises(library.UriTemplateExpansionError) as expansion:
        library.UriTemplate.parse("{a:1}").expand({"a": ["x"]})
    assert attributes(expansion.value) == {"index", "reason"}


def test_the_types_of_the_reasons_and_the_constraints_are_public() -> None:
    for name in (
        "AddressReason",
        "NetworkReason",
        "EuiReason",
        "HostReason",
        "PunycodeReason",
        "PunycodeLimit",
        "IriReason",
        "MailboxReason",
        "UriTemplateReason",
        "ExpansionReason",
        "HostPortReason",
        "Constraint",
    ):
        assert name in library.__all__
        assert typing.get_args(getattr(library, name))
    assert typing.get_args(library.Host) == (
        library.HostName,
        ipaddress.IPv4Address,
        ipaddress.IPv6Address,
    )


def test_every_hint_resolves() -> None:
    for name, thing in PUBLIC:
        if name in TYPES:
            continue
        members = [thing]
        if inspect.isclass(thing):
            members += [
                member
                for member_name, member in vars(thing).items()
                if (inspect.isfunction(member) or isinstance(member, property | classmethod))
                and member_name != "__init_subclass__"
            ]
        for member in members:
            target = member.fget if isinstance(member, property) else member
            target = target.__func__ if isinstance(target, classmethod) else target
            if inspect.isclass(target) or callable(target):
                typing.get_type_hints(target)
        assert name


def test_no_module_holds_a_mutable_value_that_callers_share() -> None:
    mutable = (dict, list, set, bytearray)
    for path in SRC.glob("*.py"):
        module = (
            importlib.import_module(f"ltr8.internet.{path.stem}")
            if path.stem != "__init__"
            else library
        )
        for name, value in vars(module).items():
            assert not isinstance(value, mutable) or name.startswith("__"), (path.name, name)
    # And no cache, which is state that every caller shares.
    for path in SRC.glob("*.py"):
        source = path.read_text(encoding="utf-8")
        assert "functools" not in source or "cache" not in source, path.name
        assert "lru_cache" not in source, path.name


def test_the_only_imports_are_the_standard_library_and_the_family() -> None:
    allowed = set(sys.stdlib_module_names) | {"ltr8"}
    for path in SRC.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                roots = {alias.name.split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                roots = {(node.module or "").split(".")[0]}
            else:
                continue
            assert roots <= allowed, (path.name, roots)
    # The two dependencies that the project names are the family's.
    declared = (SRC.parent.parent.parent / "pyproject.toml").read_text(encoding="utf-8")
    assert declared.count('"ltr8-unicode-identifier>=1.1,<2"') == 1
    assert "git+" not in declared
    assert "allow-direct-references" not in declared
    assert declared.count('"ltr8-unicode-units>=1.0,<2"') == 1
    assert "dependencies = [" in declared


@pytest.mark.parametrize(
    "made",
    [
        lambda: HostName("a"),
        lambda: Iri("a"),
        lambda: Mailbox("a", "b"),
        lambda: UriTemplate("a"),
    ],
)
def test_a_value_is_made_by_a_read_alone(made: Callable[[], object]) -> None:
    with pytest.raises(TypeError):
        made()


@pytest.mark.parametrize(
    "cls",
    [
        HostName,
        HostNameParser,
        HostPort,
        HostPortParser,
        Iri,
        IriParser,
        Mailbox,
        MailboxParser,
        UriParser,
        UriTemplate,
        UriTemplateParser,
        library.IPv4AddressParser,
        library.IPv6AddressParser,
        library.IPv4NetworkParser,
        library.IPv6NetworkParser,
    ],
)
def test_no_class_is_subclassed(cls: type) -> None:
    with pytest.raises(TypeError, match="cannot be subclassed"):

        class Sub(cls):  # type: ignore[misc]
            pass


def test_a_value_and_a_parser_do_not_change() -> None:
    values: list[Any] = [
        HostName.parse("a.example"),
        parse_uri("a:b"),
        Mailbox.parse("a@b.example"),
        UriTemplate.parse("{a}"),
        HostPort.parse("a:80"),
        UriParser(),
        HostPortParser(),
        library.IPv4AddressParser(),
    ]
    for value in values:
        with pytest.raises(AttributeError):
            value.extra = 1
        with pytest.raises(AttributeError):
            del value.__class__
        with pytest.raises(AttributeError):
            value._text = "x"


def test_values_pickle_and_compare_by_what_they_hold() -> None:
    values: list[Any] = [
        HostName.parse("B\u00fccher.example"),
        parse_uri("http://h:80/p?q#f"),
        library.parse_iri("//h/\u00fc"),
        Mailbox.parse("a@b.example"),
        UriTemplate.parse("{+a}/{b*}"),
        HostPort.parse("[::1]:80"),
        parse_host("192.0.2.1"),
        parse_ipv4_network("10.0.0.1/8"),
        UriParser(schemes=["b", "A"], max_length=9000),
        UriTemplateParser(max_level=2),
        MailboxParser(allow_dot_atom_domain=True, min_length=3),
        HostPortParser(allow_idn=False, min_port=1, max_port=2),
        library.IPv4NetworkParser(within=["10.0.0.0/8"], excluding=["10.1.0.0/16"]),
        library.IPv6AddressParser(within=["2001:db8::/32"]),
    ]
    for value in values:
        again = pickle.loads(pickle.dumps(value))
        assert again == value
        assert hash(again) == hash(value)
        assert repr(again) == repr(value)
    assert HostName.parse("B\u00dcCHER".lower() + ".example") == HostName.parse(
        "xn--bcher-kva.example"
    )
    assert HostName.parse("a") != "a"
    assert HostName.parse("a.example") != Mailbox.parse("a@b.example")


def test_resolved_options_make_one_parser() -> None:
    assert UriParser(max_length=8192) == UriParser()
    assert UriParser(min_length=0, allow_relative=True) == UriParser()
    assert UriParser(schemes=["b", "A", "a"]) == UriParser(schemes=("a", "B"))
    assert UriParser(schemes=["a"]) != IriParser(schemes=["a"])
    assert UriParser(max_length=9000) != UriParser()
    assert UriParser(schemes=["a"]) != UriParser(schemes=["b"])
    assert UriParser(allow_fragment=False) != UriParser()
    assert HostPortParser(min_port=1) != HostPortParser(min_port=2)
    assert MailboxParser(allow_internationalized=True) != MailboxParser()
    assert library.IPv4AddressParser(within=["10.0.0.0/8"]) != library.IPv4AddressParser()
    assert hash(UriParser(schemes=["b", "a"])) == hash(UriParser(schemes=["a", "b"]))
    assert UriTemplateParser(max_level=4, max_length=8192) == UriTemplateParser()
    assert HostPortParser(allow_idn=True, allow_no_port=True) == HostPortParser()
    assert HostNameParser(allow_idn=True) == HostNameParser()
    assert MailboxParser(allow_dot_atom_domain=False) == MailboxParser()
    assert MailboxParser(allow_dot_atom_domain=True, max_length=1024) == MailboxParser(
        allow_dot_atom_domain=True
    )
    parser = library.IPv4NetworkParser(within=["10.0.0.0/8", "10.0.0.0/8", "9.0.0.0/8"])
    assert parser == library.IPv4NetworkParser(within=["9.0.0.0/8", "10.0.0.0/8"])
    assert library.IPv4AddressParser(excluding=[]) == library.IPv4AddressParser()
    assert repr(UriParser(max_length=9000)) == "UriParser(max_length=9000)"
    assert repr(UriParser()) == "UriParser()"
    assert {UriParser(), UriParser(max_length=8192)} == {UriParser()}


_LOOSE: Any = library


@pytest.mark.parametrize(
    ("make", "error"),
    [
        (lambda: _LOOSE.UriParser(max_length="8"), TypeError),
        (lambda: _LOOSE.UriParser(max_length=True), TypeError),
        (lambda: _LOOSE.UriParser(max_length=1.5), TypeError),
        (lambda: _LOOSE.UriParser(schemes="http"), TypeError),
        (lambda: _LOOSE.UriParser(schemes=[b"http"]), TypeError),
        (lambda: _LOOSE.UriParser(schemes=[1]), TypeError),
        (lambda: _LOOSE.UriParser(allow_relative=1), TypeError),
        (lambda: _LOOSE.UriParser(allow_relative="no"), TypeError),
        (lambda: _LOOSE.UriParser(max_length=65537), ValueError),
        (lambda: _LOOSE.UriParser(min_length=-1), ValueError),
        (lambda: _LOOSE.UriParser(schemes=[]), ValueError),
        (lambda: _LOOSE.UriTemplateParser(max_level=0), ValueError),
        (lambda: _LOOSE.UriTemplateParser(max_level=True), TypeError),
        (lambda: _LOOSE.MailboxParser(max_length=5), ValueError),
        (lambda: _LOOSE.MailboxParser(allow_dot_atom_domain=True, max_length=8193), ValueError),
        (lambda: _LOOSE.HostPortParser(min_port=65536), ValueError),
        (lambda: _LOOSE.HostPortParser(min_port=5, max_port=4), ValueError),
        (lambda: _LOOSE.HostPortParser(min_port=2.0), TypeError),
        (lambda: _LOOSE.IPv4AddressParser(within="10.0.0.0/8"), TypeError),
        (lambda: _LOOSE.IPv4AddressParser(within=[b"10.0.0.0/8"]), TypeError),
        (lambda: _LOOSE.IPv4AddressParser(within=[]), ValueError),
        (lambda: _LOOSE.IPv4AddressParser(within=["::/0"]), ValueError),
        (lambda: _LOOSE.IPv4AddressParser(within=[1]), TypeError),
        (lambda: _LOOSE.IPv4NetworkParser(min_prefix=33), ValueError),
        (lambda: _LOOSE.IPv4NetworkParser(min_prefix=5, max_prefix=4), ValueError),
        (lambda: _LOOSE.IPv6NetworkParser(max_prefix=-1), ValueError),
        (lambda: _LOOSE.IPv6NetworkParser(max_prefix=True), TypeError),
    ],
)
def test_options_that_make_no_parser(make: Callable[[], object], error: type[Exception]) -> None:
    with pytest.raises(error):
        make()


def test_a_zone_identifier_is_refused_wherever_a_value_is_taken() -> None:
    zoned = ipaddress.IPv6Address("fe80::1%eth0")
    for take in (
        lambda: address_text(zoned),
        lambda: host_text(zoned),
        lambda: HostPort(zoned),
        lambda: library.IPv6AddressParser().violation(zoned),
        lambda: library.IPv6AddressParser(within=["fe80::/10"]).violation(zoned),
    ):
        with pytest.raises(ValueError, match="zone identifier"):
            take()
    for text in ("fe80::1%eth0", "fe80::1%", "[fe80::1%25eth0]", "::1%a b"):
        assert try_parse_ipv6(text) is None
        assert library.try_parse_host(text) is None
        assert library.HostPort.try_parse(text) is None


# Where ``ipaddress`` takes a text that the library refuses, on every Python that is tested.
IPADDRESS_TAKES = [
    (ipaddress.IPv6Address, try_parse_ipv6, "::1%eth0"),
    (ipaddress.IPv6Address, try_parse_ipv6, "fe80::1%0"),
    (ipaddress.IPv6Address, try_parse_ipv6, "::1%a b"),
    (ipaddress.IPv4Interface, library.try_parse_ipv4_network, "10.0.0.0"),
    (ipaddress.IPv4Interface, library.try_parse_ipv4_network, "10.0.0.0/255.0.0.0"),
    (ipaddress.IPv4Interface, library.try_parse_ipv4_network, "10.0.0.0/0.255.255.255"),
    (ipaddress.IPv4Interface, library.try_parse_ipv4_network, "10.0.0.0/08"),
    (ipaddress.IPv6Interface, try_parse_ipv6_network, "2001:db8::"),
    (ipaddress.IPv6Interface, try_parse_ipv6_network, "2001:db8::/032"),
    (ipaddress.IPv6Interface, try_parse_ipv6_network, "::1%eth0/64"),
]
# Where it refuses a text that the library takes: a network with host bits.
IPADDRESS_REFUSES = [
    (ipaddress.IPv4Network, library.try_parse_ipv4_network, "10.0.0.1/8"),
    (ipaddress.IPv6Network, try_parse_ipv6_network, "2001:db8::1/32"),
]


@pytest.mark.parametrize(("host", "ours", "text"), IPADDRESS_TAKES)
def test_where_ipaddress_takes_what_the_standard_refuses(
    host: Callable[[str], object], ours: Callable[[str], object], text: str
) -> None:
    host(text)
    assert ours(text) is None


@pytest.mark.parametrize(("host", "ours", "text"), IPADDRESS_REFUSES)
def test_where_ipaddress_refuses_what_the_standard_has(
    host: Callable[..., object], ours: Callable[[str], object], text: str
) -> None:
    with pytest.raises(ValueError, match="host bits"):
        host(text)
    assert ours(text) is not None


def test_a_network_with_host_bits_is_an_interface_and_a_parser_answers_a_network() -> None:
    read = parse_ipv4_network("10.1.2.3/8")
    assert type(read) is ipaddress.IPv4Interface
    assert str(read.ip) == "10.1.2.3"
    assert read.network.prefixlen == 8
    answered = library.IPv4NetworkParser().parse("10.0.0.0/8")
    assert type(answered) is ipaddress.IPv4Network
    assert library.network_text(read) == "10.1.2.3/8"
    assert library.network_text(answered) == "10.0.0.0/8"
    assert type(parse_ipv6_network("::1/64")) is ipaddress.IPv6Interface


def test_the_host_is_asked_by_its_own_type_and_the_writer_is_the_standards() -> None:
    assert type(parse_ipv4("1.2.3.4")) is ipaddress.IPv4Address
    assert type(parse_ipv6("::1")) is ipaddress.IPv6Address
    # The mapped prefix alone is a dotted quad, and the text is lower case, on every Python.
    assert address_text(parse_ipv6("::FFFF:1.2.3.4")) == "::ffff:1.2.3.4"
    assert address_text(parse_ipv6("64:ff9b::1.2.3.4")) == "64:ff9b::102:304"
    assert address_text(parse_ipv6("1:0:0:2:0:0:0:3")) == "1:0:0:2::3"
    assert address_text(parse_ipv6("1:0:2:0:3:0:4:5")) == "1:0:2:0:3:0:4:5"
    assert address_text(parse_ipv6("1:2:3:4:5:6:0:0")) == "1:2:3:4:5:6::"
    assert address_text(parse_ipv6("1:0:3:4:5:6:7:8")) == "1:0:3:4:5:6:7:8"


class Lying(str):
    """A ``str`` whose own methods say what they like, which a read must not ask."""

    def __len__(self) -> int:
        return 0

    def __getitem__(self, key: Any) -> Any:
        return "x"

    def __str__(self) -> str:
        return "lie"

    def __iter__(self) -> Any:
        return iter("x")

    def find(self, *args: Any) -> int:
        return -1

    def encode(self, *args: Any, **kwargs: Any) -> bytes:
        return b""


def test_a_str_subclass_is_read_by_its_own_text() -> None:
    assert parse_ipv4(Lying("1.2.3.4")) == ipaddress.IPv4Address("1.2.3.4")
    assert is_ipv4(Lying("1.2.3.4"))
    assert HostName.parse(Lying("B\u00fccher.example")).unicode == "b\u00fccher.example"
    assert parse_uri(Lying("http://h/p")).path == "/p"
    assert Mailbox.parse(Lying("a@b.example")).domain == "b.example"
    assert UriTemplate.parse(Lying("{a}")).variables == ("a",)
    assert type(parse_uri(Lying("http://h/p")).path) is str
    assert UriTemplate.parse("{a}").expand({"a": Lying("\u00e9")}) == "%C3%A9"
    with pytest.raises(InternetSyntaxError) as raised:
        parse_ipv4(Lying("1.2.3.x"))
    assert raised.value.index == 6
    assert "lie" not in str(raised.value)


@pytest.mark.parametrize(
    "read",
    [
        parse_ipv4,
        parse_ipv6,
        parse_ipv4_network,
        library.parse_eui48,
        HostName.parse,
        parse_host,
        HostPort.parse,
        parse_uri,
        library.parse_iri,
        Mailbox.parse,
        UriTemplate.parse,
        library.decode_punycode,
        library.UriParser().parse,
        library.try_parse_ipv4,
        library.is_ipv4,
        library.HostName.is_valid,
    ],
)
def test_octets_are_no_text(read: Callable[..., object]) -> None:
    for octets in (b"1.2.3.4", bytearray(b"1.2.3.4"), memoryview(b"1.2.3.4"), None, 4):
        with pytest.raises(TypeError, match="must be a str"):
            read(octets)


def test_a_range_is_read_as_re_reads_it() -> None:
    text = "xx1.2.3.4yy"
    assert parse_ipv4(text, 2, 9) == ipaddress.IPv4Address("1.2.3.4")
    assert try_parse_ipv4(text, -50, 9) is None
    assert try_parse_ipv4(text, 2, 5000) is None
    assert try_parse_ipv4(text, 9, 2) is None
    with pytest.raises(InternetSyntaxError) as raised:
        parse_ipv4(text, 2, 8)
    assert raised.value.index == 8
    for bad in (1.5, "1", None):
        with pytest.raises(TypeError):
            parse_ipv4("1.2.3.4", bad)  # type: ignore[arg-type]
    assert try_parse_ipv4("x1.2.3.4", True) is not None
    with pytest.raises(InternetSyntaxError) as raised:
        parse_ipv4("\u00e91.2.3.4\u00e9", 1, 7)
    assert raised.value.index == 7


def test_a_refusal_holds_nothing_of_the_text_and_nothing_chains() -> None:
    marker = "\u00e9\u4e2d\U0001f600"
    texts: list[tuple[Callable[[str], object], str]] = [
        (parse_ipv4, f"1.2.{marker}"),
        (parse_ipv6, f"::{marker}"),
        (parse_ipv4_network, f"1.2.3.4/{marker}"),
        (library.parse_eui48, f"{marker}-00-00-00-00-00"),
        (HostName.parse, f"a{marker}.example."),
        (HostName.parse, f"{marker}..example"),
        (HostName.parse, f"xn--{marker}"),
        (parse_host, f"[{marker}]"),
        (HostPort.parse, f"example.{marker}:x"),
        (HostPort.parse, f"{marker}:80:80"),
        (parse_uri, f"http://h/{marker}"),
        (library.parse_iri, f"http://h/{marker}%zz"),
        (Mailbox.parse, f"{marker}@example.com"),
        (Mailbox.parse, f"a@{marker}..com"),
        (UriTemplate.parse, f"{{a{marker}}}"),
        (library.decode_punycode, f"{marker}-a"),
        (UriParser(max_length=5).parse, f"http://{marker}"),
        (UriParser(schemes=["ftp"]).parse, f"http://{marker}"),
        (IriParser(min_length=50).parse, f"http://{marker}"),
        (IriParser(max_length=5).parse, f"http://{marker}"),
        (UriTemplateParser(max_length=3).parse, f"{{a{marker}}}"),
        (UriTemplateParser(min_length=50).parse, f"{{a{marker}}}"),
        (MailboxParser(allow_internationalized=True).parse, f"{marker * 40}@example.com"),
        (MailboxParser(allow_dot_atom_domain=True, max_length=5).parse, f"{marker}@b"),
        (MailboxParser(allow_dot_atom_domain=True, min_length=50).parse, f"{marker}@b"),
        (HostNameParser(allow_idn=False).parse, f"{marker}.example"),
        (library.decode_punycode, marker * 100),
        (library.decode_punycode, f"a{marker}"),
    ]
    for read, text in texts:
        with pytest.raises(InternetError) as raised:
            read(text)
        error = raised.value
        shown = f"{error!s}|{error!r}|{error.args!r}"
        assert not any(character in shown for character in marker), (read, shown)
        assert text not in shown
        assert error.__context__ is None
        assert error.__cause__ is None or isinstance(error.__cause__, InternetSyntaxError)
        assert isinstance(error, ValueError)
    for written in (marker * 100, marker + "\ud800"):
        with pytest.raises(ValueError, match=r"longer than 256|lone surrogate") as writing:
            library.encode_punycode(written)
        assert not any(character in str(writing.value) for character in marker)
        assert writing.value.__context__ is None
    with pytest.raises(UriTemplateExpansionError) as expansion:
        UriTemplate.parse("{v:1}").expand({"v": [marker]})
    assert marker not in f"{expansion.value!s}{expansion.value!r}"
    assert expansion.value.__context__ is None
    with pytest.raises(UriTemplateExpansionError) as lone:
        UriTemplate.parse("{v}").expand({"v": "a\ud800"})
    assert lone.value.reason == "NOT_UNICODE"
    assert lone.value.__context__ is None


def test_a_host_and_port_that_is_refused_for_its_host_has_the_hosts_refusal_as_its_cause() -> None:
    with pytest.raises(library.HostPortSyntaxError) as raised:
        HostPort.parse("a..b:80")
    assert raised.value.reason == "HOST"
    assert isinstance(raised.value.__cause__, library.HostSyntaxError)
    assert raised.value.__cause__.reason == "EMPTY_LABEL"
    assert raised.value.__cause__.index == 2
    with pytest.raises(library.HostPortSyntaxError) as long:
        HostPort.parse(".".join(["a" * 63] * 4))
    assert long.value.reason == "HOST_TOO_LONG"
    assert long.value.index is None
    assert long.value.__cause__.reason == "NAME_TOO_LONG"  # type: ignore[union-attr]


def test_the_errors_are_the_documented_classes() -> None:
    assert issubclass(library.InternetSyntaxError, InternetError)
    assert issubclass(InternetConstraintError, InternetError)
    assert issubclass(InternetError, ValueError)
    assert issubclass(UriTemplateExpansionError, InternetError)
    with pytest.raises(library.HostNameConstraintError) as raised:
        HostNameParser(allow_idn=False).parse("b\u00fccher.example")
    assert raised.value.constraint == "ALLOW_IDN"
    assert str(raised.value) == "the name holds an A-label or a U-label, which allow_idn refuses"
    assert raised.value.args == (str(raised.value), "ALLOW_IDN")
    with pytest.raises(library.IriConstraintError) as length:
        UriParser(max_length=3).parse("http://\u00e9")
    assert length.value.constraint == "MAX_LENGTH"
    with pytest.raises(library.IriConstraintError) as short:
        UriParser(min_length=20).parse("a")
    assert short.value.constraint == "MIN_LENGTH"


# The limits, in code points, and the standards' own, in octets.

# One character of each width in UTF-8, and a lone surrogate, which counts one as any does.
WIDTHS = ["a", "\u00e9", "\u0800", "\U00020000"]


@pytest.mark.parametrize("character", WIDTHS)
def test_a_default_length_is_of_code_points_at_one_under_and_one_over(character: str) -> None:
    assert parse_uri.__name__ == "parse_uri"
    for count, kept in ((8191, True), (8192, True), (8193, False)):
        text = character * count
        for read in (library.parse_iri, library.parse_uri):
            if kept and (read is library.parse_iri or character == "a"):
                assert read(text).path == text
            elif kept:
                with pytest.raises(library.IriSyntaxError) as syntax:
                    read(text)
                assert syntax.value.reason == "NON_ASCII"
            else:
                with pytest.raises(library.IriConstraintError) as raised:
                    read(text)
                assert raised.value.constraint == "MAX_LENGTH"
                assert str(raised.value) == "the text is longer than max_length, 8192 code points"
    # A range counts its own code points, and a character is one of them whatever its octets.
    padded = "\u0800" + character * 8192 + "\U00020000"
    assert library.parse_iri(padded, 1, 8193).path == character * 8192
    with pytest.raises(library.IriConstraintError):
        library.parse_iri(padded, 1, 8194)
    assert UriTemplate.parse(character * 8192) is not None
    with pytest.raises(library.UriTemplateConstraintError):
        UriTemplate.parse(character * 8193)
    # The upper bounds are of code points as well.
    assert IriParser(max_length=65536).parse(character * 65536).path == character * 65536
    with pytest.raises(library.IriConstraintError):
        IriParser(max_length=65536).parse(character * 65537)
    with pytest.raises(library.UriTemplateConstraintError):
        UriTemplateParser(max_length=65536).parse(character * 65537)


@pytest.mark.parametrize("character", WIDTHS)
def test_a_minimum_and_a_maximum_are_of_code_points_at_one_under_and_one_over(
    character: str,
) -> None:
    for parser in (
        IriParser(min_length=4, max_length=4),
        UriTemplateParser(min_length=4, max_length=4),
    ):
        assert parser.is_valid(character * 4)
        assert not parser.is_valid(character * 3)
        assert not parser.is_valid(character * 5)
        too_few = pytest.raises(InternetConstraintError)
        with too_few as short:
            parser.parse(character * 3)
        assert short.value.constraint == "MIN_LENGTH"
        assert str(short.value) == "the text is shorter than min_length, 4 code points"
        with pytest.raises(InternetConstraintError) as long:
            parser.parse(character * 5)
        assert long.value.constraint == "MAX_LENGTH"
        assert str(long.value) == "the text is longer than max_length, 4 code points"
    atoms = MailboxParser(allow_dot_atom_domain=True, allow_internationalized=True)
    boxes = MailboxParser(
        allow_dot_atom_domain=True, allow_internationalized=True, min_length=6, max_length=6
    )
    assert atoms.is_valid(character * 4 + "@a")
    assert boxes.is_valid(character * 4 + "@a")
    assert not boxes.is_valid(character * 3 + "@a")
    assert not boxes.is_valid(character * 5 + "@a")


def test_a_lone_surrogate_and_a_pair_are_one_code_point_each() -> None:
    assert IriParser(max_length=1, min_length=1).is_valid("\ud800") is False  # a surrogate: no IRI
    with pytest.raises(library.IriConstraintError):
        IriParser(max_length=0).parse("\ud800")
    with pytest.raises(library.IriConstraintError):
        IriParser(min_length=2).parse("\ud800")
    with pytest.raises(library.IriConstraintError):
        IriParser(max_length=0).parse("\U0001f600")
    assert IriParser(max_length=1, min_length=1).try_parse("\ud800") is None
    pair = "\ud83d\ude00"  # two code points in Python, a lone high and a lone low
    with pytest.raises(library.IriConstraintError):
        IriParser(max_length=1).parse(pair)
    assert IriParser(max_length=2).try_parse(pair) is None  # judged, and refused for the character
    assert UriTemplateParser(max_length=0).parse("") == UriTemplate.parse("")
    with pytest.raises(library.UriTemplateConstraintError):
        UriTemplateParser(max_length=0).parse("a")
    assert MailboxParser(allow_dot_atom_domain=True, max_length=3).parse("a@b").domain == "b"


@pytest.mark.parametrize("character", WIDTHS)
def test_a_local_part_is_of_64_octets_whatever_its_characters_are(character: str) -> None:
    width = len(character.encode("utf-8"))
    whole = 64 // width
    kept = character * whole + "a" * (64 - whole * width)
    assert len(kept.encode("utf-8")) == 64
    over = kept + "a"
    parser = MailboxParser(allow_internationalized=True)
    assert parser.parse(kept + "@example.com").local_part == kept
    # One octet under is read as well.
    assert parser.parse(kept[:-1] + "@example.com").local_part == kept[:-1]
    with pytest.raises(library.MailboxSyntaxError) as raised:
        parser.parse(over + "@example.com")
    assert (raised.value.reason, raised.value.index) == ("LOCAL_PART_TOO_LONG", None)
    assert str(raised.value) == "the local part is longer than 64 octets"
    # Two characters that are octets of one standing together are no shortcut: 33 of U+00E9.
    with pytest.raises(library.MailboxSyntaxError) as wide:
        parser.parse("\u00e9" * 33 + "@example.com")
    assert wide.value.reason == "LOCAL_PART_TOO_LONG"
    assert Mailbox.parse("a" * 64 + "@example.com").local_part == "a" * 64
    with pytest.raises(library.MailboxSyntaxError) as ascii_over:
        Mailbox.parse("a" * 65 + "@example.com")
    assert ascii_over.value.reason == "LOCAL_PART_TOO_LONG"


@pytest.mark.parametrize("character", ["\u00e9", "\u0800", "\U00020000"])
def test_punycode_is_of_256_code_points_at_one_under_and_one_over(character: str) -> None:
    for count in (255, 256):
        # Judged by what it holds, which is no digit: a refusal that is no limit.
        with pytest.raises(library.PunycodeSyntaxError) as held:
            library.decode_punycode(character * count)
        assert held.value.reason == "DIGIT"
    with pytest.raises(library.PunycodeLimitError) as raised:
        library.decode_punycode(character * 257)
    assert (raised.value.limit, raised.value.bound, raised.value.index) == ("TOO_LONG", 256, 0)
    assert str(raised.value) == "the Punycode is longer than 256 code points"
    assert raised.value.args == (str(raised.value), "TOO_LONG", 256, 0)
    with pytest.raises(library.PunycodeSyntaxError) as in_range:
        library.decode_punycode("a" + character * 257 + "b", 1, 257)
    assert in_range.value.reason == "DIGIT"
    with pytest.raises(library.PunycodeLimitError) as past:
        library.decode_punycode("a" + character * 257 + "b", 1, 258)
    assert (past.value.limit, past.value.index) == ("TOO_LONG", 1)
    written = library.encode_punycode(character * 100)
    assert library.decode_punycode(written) == character * 100
    # More than 256 code points: refused for the text, and its message states the limit.
    with pytest.raises(
        library.PunycodeLimitError, match="longer than 256 code points"
    ) as too_long_text:
        library.encode_punycode(character * 257)
    assert (too_long_text.value.limit, too_long_text.value.bound, too_long_text.value.index) == (
        "TOO_LONG",
        256,
        None,
    )
    # Fewer, whose Punycode passes 256: refused for the Punycode.
    with pytest.raises(library.PunycodeLimitError, match="the Punycode is longer") as too_long_code:
        library.encode_punycode(character * 256)
    assert too_long_code.value.index is None
    assert isinstance(too_long_code.value, library.PunycodeError)


def test_a_text_too_long_for_a_bound_is_refused_before_one_character_of_it_is_judged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    judged: list[int] = []
    from ltr8.internet import _scan_reference

    real = _scan_reference.scan_reference

    def counting(s: str, *, iri: bool) -> Any:
        judged.append(len(s))
        return real(s, iri=iri)

    monkeypatch.setattr(_scan_reference, "scan_reference", counting)
    monkeypatch.setattr(
        importlib.import_module("ltr8.internet._reference"), "scan_reference", counting
    )
    for text in ("a" * 10**6, "\x00" * 10**6):
        with pytest.raises(library.IriConstraintError):
            parse_uri(text)
    assert judged == []
    assert is_ipv4("1.2.3.4")


def test_a_read_of_a_range_reads_the_range_and_copies_nothing_else() -> None:
    huge = "a" * 10**7 + "1.2.3.4" + "b" * 10**7
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        assert parse_ipv4(huge, 10**7, 10**7 + 7) == ipaddress.IPv4Address("1.2.3.4")
        peak = tracemalloc.get_traced_memory()[1] - before
    finally:
        tracemalloc.stop()
    assert peak < 4096


def test_a_label_past_63_is_refused_before_any_character_of_it_is_judged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    counted: list[int] = []
    real = importlib.import_module("ltr8.internet._scan_name").character_violation

    def counting(label: str) -> int | None:
        counted.append(len(label))
        found: int | None = real(label)
        return found

    monkeypatch.setattr("ltr8.internet._scan_name.character_violation", counting)
    for name in ("\u00fc" * 60, "a." + "\u00fc" * 60, "\u00fc" * 10**5):
        with pytest.raises(library.HostSyntaxError) as raised:
            HostName.parse(name)
        assert raised.value.reason == "LABEL_TOO_LONG"
    assert counted == []
    assert HostName.parse("\u00fc" * 20 + ".a") is not None
    assert counted == [20]


def test_a_name_that_is_too_long_keeps_no_label() -> None:
    labels = ".".join(["a" * 63] * 4)
    with pytest.raises(library.HostSyntaxError) as raised:
        HostName.parse(labels)
    assert (raised.value.reason, raised.value.index) == ("NAME_TOO_LONG", None)
    # A fault later in the text is the one that is reported: NAME_TOO_LONG is the last judged.
    with pytest.raises(library.HostSyntaxError) as later:
        HostName.parse(labels + ".-")
    assert (later.value.reason, later.value.index) == ("LABEL_HYPHEN", len(labels) + 1)


# URI Template expansion.


@pytest.mark.parametrize(
    ("template", "variables", "expected"),
    [
        ("{a}", {"a": "\u00e9"}, "%C3%A9"),
        ("{+a}", {"a": "a b%41"}, "a%20b%41"),
        ("{#a}", {"a": "/?#"}, "#/?#"),
        ("{a}", {"a": None}, ""),
        ("{a}", {}, ""),
        ("{a}", {"a": []}, ""),
        ("{a}", {"a": {}}, ""),
        ("{a,b}", {"a": "1", "b": None}, "1"),
        ("{?a,b}", {"a": "1", "b": "2"}, "?a=1&b=2"),
        ("{;a}", {"a": ""}, ";a"),
        ("{?a}", {"a": ""}, "?a="),
        ("{a:2}", {"a": "abc"}, "ab"),
        ("{a:2}", {"a": "\U0001f600\U0001f600\U0001f600"}, "%F0%9F%98%80%F0%9F%98%80"),
        ("{+a:2}", {"a": "%41"}, "%254"),
        ("{+a:3}", {"a": "%41"}, "%41"),
        ("{a*}", {"a": ["x", "y"]}, "x,y"),
        ("{/a*}", {"a": ["x", "y"]}, "/x/y"),
        ("{?a*}", {"a": {"k": "v", "e": ""}}, "?k=v&e="),
        ("{;a*}", {"a": {"k": "v", "e": ""}}, ";k=v;e"),
        ("{a}", {"a": {"k": "\u00e9"}}, "k,%C3%A9"),
        ("\u00e9{a}", {"a": "1"}, "%C3%A91"),
        ("%41{a}", {"a": "1"}, "%411"),
        ("{.a,b}", {"a": "1", "b": "2"}, ".1.2"),
    ],
)
def test_expansion(template: str, variables: dict[str, Any], expected: str) -> None:
    assert UriTemplate.parse(template).expand(variables) == expected
    assert UriTemplate.parse(template).expand(variables.get) == expected


def test_expansion_is_of_the_values_the_caller_gives() -> None:
    parsed = UriTemplate.parse("{a}{b}")
    assert parsed.expand({"a": ("x", "y"), "b": ["z"]}) == "x,yz"
    bads: list[Any] = [1, b"x", 1.5, True, object(), {1: "x"}, {"k": 1}, ["x", 1], [b"x"]]
    for bad in bads:
        with pytest.raises(TypeError):
            parsed.expand({"a": bad})
    with pytest.raises(UriTemplateExpansionError) as raised:
        UriTemplate.parse("{a}{b:3}").expand({"a": "1", "b": ["x"]})
    assert (raised.value.reason, raised.value.index) == ("PREFIX_OF_COMPOSITE", 4)
    assert (
        str(raised.value)
        == "the variable at index 4 of the template is a list or a map with a prefix"
    )
    # A lone surrogate beyond the prefix's cut is not expanded and refuses nothing.
    assert UriTemplate.parse("{a:1}").expand({"a": "x\ud800"}) == "x"
    with pytest.raises(UriTemplateExpansionError):
        UriTemplate.parse("{a:2}").expand({"a": "x\ud800"})
    assert UriTemplate.parse("{a}").level == 1
    assert UriTemplate.parse("{a,b}").level == 3
    assert UriTemplate.parse("{+a}").level == 2
    assert UriTemplate.parse("{a:3}").level == 4
    assert UriTemplate.parse("{a}{b}{a}").variables == ("a", "b")


def test_expansion_is_unbounded_and_the_library_adds_no_limit_to_it() -> None:
    template = UriTemplate.parse("{a}" * 2000)
    assert template.expand({"a": "x" * 5000}) == "x" * 5000 * 2000


# IDNA2008.


def test_the_properties_of_a_code_point_follow_rfc_5892_over_the_hosts_unicode() -> None:
    expected = {
        "a": "PVALID",
        "-": "PVALID",
        "A": "DISALLOWED",
        "\u00df": "PVALID",
        "\u00b7": "CONTEXTO",
        "\u200c": "CONTEXTJ",
        "\u200d": "CONTEXTJ",
        "\u0640": "DISALLOWED",
        "\u3007": "PVALID",
        "\ud800": "DISALLOWED",
        "\U0010ffff": "DISALLOWED",
        "\ufdd0": "DISALLOWED",
        "\u0378": "UNASSIGNED",
        "\u2028": "DISALLOWED",
        "\u1100": "DISALLOWED",
        "\u00fc": "PVALID",
        "\u0660": "CONTEXTO",
    }
    for character, wanted in expected.items():
        assert idna_property(character) == wanted, hex(ord(character))
    with pytest.raises(ValueError, match="one code point"):
        idna_property("ab")
    with pytest.raises(ValueError, match="one code point"):
        idna_property("")
    with pytest.raises(TypeError):
        idna_property(b"a")  # type: ignore[arg-type]
    assert unicodedata.unidata_version


def test_the_idna_checks_of_a_label() -> None:
    assert idna_character_violation("abc") is None
    assert idna_character_violation("a\u00b7b") == 1
    assert idna_character_violation("l\u00b7l") is None
    assert idna_character_violation("A") == 0
    assert idna_character_violation("a\u200c") == 1
    assert idna_character_violation("\u0915\u094d\u200c\u0937") is None
    assert idna_character_violation("\u0627\u200c") == 1
    assert idna_has_right_to_left("\u05d0") is True
    assert idna_has_right_to_left("abc") is False
    assert idna_bidi_violation("abc") is None
    assert idna_bidi_violation("1abc") == 1
    assert idna_bidi_violation("\u05d0a") == 2
    assert idna_bidi_violation("\u05d0-") == 3
    assert idna_bidi_violation("a\u05d0") == 5
    assert idna_bidi_violation("a-") == 6


def test_a_host_name_is_judged_by_its_labels() -> None:
    assert HostName.parse("EXAMPLE.Com").ascii == "example.com"
    # Only the ASCII letters fold: the Kelvin sign is no K.
    with pytest.raises(library.HostSyntaxError) as kelvin:
        HostName.parse("\u212a.example")
    assert kelvin.value.reason == "NOT_NFC"
    assert HostName.parse("xn--bcher-kva.example").unicode == "b\u00fccher.example"
    assert HostName.parse("b\u00fccher.example").ascii == "xn--bcher-kva.example"
    assert HostName.parse("xn--bcher-kva.example") == HostName.parse("b\u00fccher.example")
    # Bidi: a name that reads right to left is judged whole.
    with pytest.raises(library.HostSyntaxError) as bidi:
        HostName.parse("b.1a.\u05d0")
    assert (bidi.value.reason, bidi.value.index) == ("BIDI_RULE", 2)
    assert HostName.parse("\u05d0.\u05d1").unicode == "\u05d0.\u05d1"
    # Join controls need their context.
    assert HostName.parse("\u0915\u094d\u200d\u0937").unicode == "\u0915\u094d\u200d\u0937"
    with pytest.raises(library.HostSyntaxError) as joiner:
        HostName.parse("a\u200d")
    assert (joiner.value.reason, joiner.value.index) == ("CHARACTER_NOT_PERMITTED", 1)
    # Punycode that overflows or decodes to ASCII is no A-label.
    for label in ("xn--a-", "xn--99999999999999", "xn--"):
        with pytest.raises(library.HostSyntaxError) as raised:
            HostName.parse(label)
        assert raised.value.reason == "NOT_AN_A_LABEL"
    assert library.encode_punycode("b\u00fccher") == "bcher-kva"
    assert library.decode_punycode("bcher-kva") == "b\u00fccher"
    with pytest.raises(ValueError, match="longer than 256"):
        library.encode_punycode("".join(chr(0x4E00 + 97 * n) for n in range(250)))
    with pytest.raises(ValueError, match="lone surrogate"):
        library.encode_punycode("\ud800")
    assert library.try_decode_punycode("a" * 300) is None
    assert isinstance(parse_host("[::1]"), ipaddress.IPv6Address)
    assert isinstance(parse_host("1.2.3.4"), ipaddress.IPv4Address)
    assert isinstance(parse_host("1.2.3.4.example"), HostName)
    assert HostPort.parse("[::1]:80").host == ipaddress.IPv6Address("::1")
    assert str(HostPort.parse("[::1]:80")) == "[::1]:80"
    assert str(HostPort(ipaddress.IPv4Address("1.2.3.4"))) == "1.2.3.4"


# Costs.


def _peak(read: Callable[[str], object], text: str) -> int:
    tracemalloc.start()
    try:
        read(text)
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def test_a_read_holds_at_most_a_few_times_its_text_in_memory() -> None:
    reference = "s:/" + "a/" * 32000
    assert _peak(IriParser(max_length=65536).parse, reference) < 8 * len(reference.encode())
    names = ".".join(["\u00fc"] * 200_000)
    assert _peak(HostName.try_parse, names) < 8 * len(names.encode())
    template = "{a}" * 20000
    assert _peak(UriTemplateParser(max_length=65536).parse, template) < 16 * len(template)
    assert _peak(parse_ipv4, "1.2.3.4") < 4096
    assert sys.version_info >= (3, 12)
    assert ModuleType is not None


# What every code point is, by the Unicode version of the host: the counts of each property, which
# a change of the library's reading of RFC 5892 moves. The hub's tool reads all 1,114,112 the same
# way on each of these.
PROPERTY_COUNTS = {
    "15.0.0": {"PVALID": 133_523, "DISALLOWED": 155_283, "UNASSIGNED": 825_279},
    "15.1.0": {"PVALID": 134_145, "DISALLOWED": 155_288, "UNASSIGNED": 824_652},
    "16.0.0": {"PVALID": 138_541, "DISALLOWED": 156_077, "UNASSIGNED": 819_467},
    "17.0.0": {"PVALID": 143_208, "DISALLOWED": 156_213, "UNASSIGNED": 814_664},
}


def test_every_code_point_has_the_property_of_the_hosts_unicode() -> None:
    counts: dict[str, int] = {}
    for code in range(0x110000):
        found = idna_property(chr(code))
        counts[found] = counts.get(found, 0) + 1
    assert counts.pop("CONTEXTO") == 25
    assert counts.pop("CONTEXTJ") == 2
    assert sum(counts.values()) + 27 == 0x110000
    known = PROPERTY_COUNTS.get(unicodedata.unidata_version)
    if known is not None:
        assert counts == known


ZONED_NETWORK = ipaddress.IPv6Network("fe80::%eth0/64")
ZONED_INTERFACE = ipaddress.IPv6Interface("fe80::1%eth0/64")


def test_a_zone_identifier_is_refused_in_a_network_and_an_interface_wherever_one_is_taken() -> None:
    for take in (
        lambda: library.network_text(ZONED_NETWORK),
        lambda: library.network_text(ZONED_INTERFACE),
        lambda: library.IPv6NetworkParser().violation(ZONED_NETWORK),
        lambda: library.IPv6NetworkParser().violation(ZONED_INTERFACE),
        lambda: library.IPv6NetworkParser(max_prefix=64).violation(ZONED_NETWORK),
        lambda: library.IPv6AddressParser(within=[ZONED_NETWORK]),
        lambda: library.IPv6AddressParser(excluding=[ZONED_NETWORK]),
        lambda: library.IPv6AddressParser(within=[ZONED_INTERFACE]),
        lambda: library.IPv6NetworkParser(within=[ZONED_NETWORK]),
        lambda: library.IPv6NetworkParser(excluding=[ZONED_NETWORK]),
        lambda: library.IPv6NetworkParser(excluding=[ZONED_INTERFACE]),
    ):
        with pytest.raises(ValueError, match="zone identifier"):
            take()


def test_an_interface_is_no_address() -> None:
    for interface in (ipaddress.IPv4Interface("1.2.3.4/8"), ipaddress.IPv6Interface("::1/64")):
        for take in (
            lambda i=interface: address_text(i),
            lambda i=interface: host_text(i),
            lambda i=interface: HostPort(i),
            lambda i=interface: library.IPv4AddressParser().violation(i),
            lambda i=interface: library.IPv6AddressParser().violation(i),
        ):
            with pytest.raises(TypeError):
                take()
    assert address_text(ipaddress.IPv4Address("1.2.3.4")) == "1.2.3.4"


def test_the_writer_of_an_eui_takes_its_count_and_no_other() -> None:
    assert library.eui48_text(b"\x00\x01\x02\x03\x04\xff") == "00-01-02-03-04-FF"
    assert library.eui64_text(bytearray(b"\x00" * 7 + b"\xab")) == "00-00-00-00-00-00-00-AB"
    assert library.eui48_text(memoryview(b"\x01" * 6)) == "01-01-01-01-01-01"
    for count in (0, 5, 7, 8):
        with pytest.raises(ValueError, match="an EUI of 6 octets is wanted"):
            library.eui48_text(bytes(count))
    for count in (6, 7, 9):
        with pytest.raises(ValueError, match="an EUI of 8 octets is wanted"):
            library.eui64_text(bytes(count))


def test_a_contextual_rule_judges_the_character_before_or_after_as_rfc_5892_says() -> None:
    # A.5 and A.6 want a Hebrew letter before; A.4 a Greek letter after.
    assert idna_character_violation("\u05d0\u05f3") is None
    assert idna_character_violation("\u05d0\u05f4") is None
    assert idna_character_violation("\u05f3\u05d0") == 0
    assert idna_character_violation("\u05f4\u05d0") == 0
    assert idna_character_violation("a\u05f3") == 1
    assert idna_character_violation("\u0375\u03b1") is None
    assert idna_character_violation("\u03b1\u0375") == 1
    assert idna_character_violation("\u0375") == 0
    # A.3 wants an l on each side.
    assert idna_character_violation("l\u00b7l") is None
    assert idna_character_violation("l\u00b7a") == 1
    assert idna_character_violation("a\u00b7l") == 1


def test_a_label_rule_of_the_whole_label_is_judged_once_for_the_label() -> None:
    # A.7 wants a Hiragana, Katakana or Han character in the label; A.8 and A.9 exclude each other.
    assert idna_character_violation("\u30fb\u30a2") is None
    assert idna_character_violation("\u30a2\u30fb") is None
    assert idna_character_violation("a\u30fb") == 1
    assert idna_character_violation("\u30fb\u30fb\u4e00") is None
    assert idna_character_violation("\u0628\u0660") is None
    assert idna_character_violation("\u0628\u06f0") is None
    assert idna_character_violation("\u0660\u06f0") == 0
    assert idna_character_violation("\u06f0\u0660") == 0


def test_the_whole_label_rules_look_at_the_label_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = 0

    def counting(character: str) -> str | None:
        nonlocal calls
        calls += 1
        return script_of(character)

    monkeypatch.setattr("ltr8.internet._idna.script_of", counting)
    for size in (100, 800):
        calls = 0
        assert idna_character_violation("\u30fb" * size + "\u30a2") is None
        assert calls <= size + 1
    for size in (100, 800):
        calls = 0
        assert idna_character_violation("\u30fb" * size) == 0
        assert calls <= size + 1


def test_a_range_that_ends_before_it_begins_is_read_as_empty() -> None:
    assert UriParser().parse("abcdef", 5, 2) == UriParser().parse("")
    assert parse_uri("abcdef", 5, 2) == parse_uri("")
    with pytest.raises(InternetConstraintError):
        UriParser(min_length=1).parse("abcdef", 5, 2)
    assert is_ipv4("1.2.3.4", 9, 3) is False
