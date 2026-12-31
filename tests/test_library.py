"""What no case of the suite states: the surface, the values, the options, and what a read does."""

import ast
import contextlib
import copy
import importlib
import inspect
import ipaddress
import pickle
import random
import sys
import tomllib
import traceback
import tracemalloc
import typing
import unicodedata
from array import array
from collections.abc import Callable
from functools import partial
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from ltr8.unicode_identifier import script_of
from ltr8.unicode_units import utf8_refusal

import ltr8.internet as library
from ltr8.internet import (
    EuiFormat,
    HostFormat,
    HostName,
    HostNameFormat,
    HostPort,
    HostPortFormat,
    InternetConstraintError,
    InternetError,
    InternetSyntaxError,
    InternetTextError,
    Ipv4AddressFormat,
    Ipv4NetworkFormat,
    Ipv6AddressFormat,
    Ipv6NetworkFormat,
    Iri,
    IriFormat,
    Mailbox,
    MailboxFormat,
    UriTemplate,
    UriTemplateExpansionError,
    UriTemplateFormat,
    address_text,
    idna_bidi_violation,
    idna_character_violation,
    idna_has_right_to_left,
    idna_property,
    parse_ipv4_network,
    parse_ipv6_network,
    try_parse_ipv6_network,
)
from ltr8.internet._octets import SUBPART, decoded, octet_index
from tests import LONE

IPV4 = Ipv4AddressFormat.STANDARD
IPV6 = Ipv6AddressFormat.STANDARD
NETWORK4 = Ipv4NetworkFormat.STANDARD
EUI48 = EuiFormat.STANDARD
EUI64 = EuiFormat(width="eui64")
NAME = HostNameFormat.STANDARD
HOST = HostFormat.STANDARD
HOST_PORT = HostPortFormat.STANDARD
MAILBOX = MailboxFormat.STANDARD
URI = IriFormat(grammar="uri")
IRI = IriFormat.STANDARD
TEMPLATE = UriTemplateFormat.STANDARD
SRC = Path(__file__).resolve().parent.parent / "src" / "ltr8" / "internet"
# Aliases of types, which are no class and have no module of their own.
TYPES = {"Host", "Constraint", "PunycodeLimit", "Octets"} | {
    n for n in library.__all__ if n.endswith("Reason")
}
PUBLIC = [(name, getattr(library, name)) for name in library.__all__]


def test_the_surface_is_what_all_names() -> None:
    assert library.__all__ == sorted(library.__all__)
    assert len(set(library.__all__)) == len(library.__all__) == 75
    for name, thing in PUBLIC:
        if name not in TYPES:
            assert thing.__module__ == "ltr8.internet", name
        assert not name.startswith("_")
    # Nothing else of the package is public: a name without an underscore that is not in __all__.
    public = {name for name in dir(library) if not name.startswith("_")}
    assert public == set(library.__all__)


def _public_classes() -> list[type]:
    """Every class of the surface, and every class nested in one as a public attribute."""
    found: list[type] = []
    waiting = [getattr(library, name) for name in library.__all__]
    while waiting:
        member = waiting.pop()
        if not inspect.isclass(member) or member in found:
            continue
        found.append(member)
        waiting += [
            value
            for attribute, value in vars(member).items()
            if not attribute.startswith("_") and inspect.isclass(value)
        ]
    return found


def test_every_public_class_names_the_package_and_is_found_by_its_name() -> None:
    classes = _public_classes()
    nested = {cls.__qualname__ for cls in classes if "." in cls.__qualname__}
    assert nested == {
        f"{fmt.__name__}.{protocol}"
        for fmt in FORMATS
        for protocol in ("ReadRefusal", "WriteRefusal")
    }
    for cls in classes:
        assert cls.__module__ == "ltr8.internet", cls.__qualname__
        # The pair finds the class, so that a pickle by reference and a copy give it back.
        found: object = library
        for part in cls.__qualname__.split("."):
            found = getattr(found, part)
        assert found is cls, cls.__qualname__
        assert pickle.loads(pickle.dumps(cls)) is cls
        assert copy.copy(cls) is cls
        assert copy.deepcopy(cls) is cls
    for fmt in FORMATS:
        signature = str(inspect.signature(fmt))
        assert "ltr8.internet._" not in signature, fmt.__name__
        for protocol in ("ReadRefusal", "WriteRefusal"):
            spelled = f"ltr8.internet.{fmt.__name__}.{protocol} | None"
            assert spelled in signature, (fmt.__name__, protocol)
            nested_protocol = getattr(fmt, protocol)
            typing.get_type_hints(nested_protocol)
            methods = [m for m in vars(nested_protocol) if not m.startswith("_")]
            assert methods, (fmt.__name__, protocol)
            for method in methods:
                hints = typing.get_type_hints(getattr(nested_protocol, method))
                assert "return" in hints, (fmt.__name__, protocol, method)
    # The library's own refusals, the defaults, are of private classes, and no public name.
    for fmt in FORMATS:
        for default in (fmt.DEFAULT_READ_REFUSAL, fmt.DEFAULT_WRITE_REFUSAL):
            assert type(default) not in classes
            assert type(default).__module__.startswith("ltr8.internet._")


# The public members of each public class, held exactly: a member added or lost is seen here, and
# a caller's code is written against these names. An exception's are those of an instance.
_READS = (
    "is_valid",
    "read",
    "read_str",
    "read_value",
    "try_read",
    "try_read_str",
    "try_read_value",
)
_WRITES = ("is_writable", "is_writable_str", "write", "write_str")
_FORMAT = (
    *_READS,
    *_WRITES,
    "DEFAULT_READ_REFUSAL",
    "DEFAULT_WRITE_REFUSAL",
    "ReadRefusal",
    "STANDARD",
    "WriteRefusal",
)
_VALUES = ("is_writable_value", "write_value")
_NETWORKS = ("excluding", "within")
_LENGTHS = ("max_length", "min_length")
MEMBERS: dict[str, tuple[str, ...]] = {
    "EuiFormat": (
        *_FORMAT,
        *_VALUES,
        "is_writable_int",
        "read_int",
        "try_read_int",
        "width",
        "write_int",
    ),
    "Ipv4AddressFormat": (*_FORMAT, *_VALUES, *_NETWORKS),
    "Ipv6AddressFormat": (*_FORMAT, *_VALUES, *_NETWORKS),
    "Ipv4NetworkFormat": (*_FORMAT, *_VALUES, *_NETWORKS, "max_prefix", "min_prefix"),
    "Ipv6NetworkFormat": (*_FORMAT, *_VALUES, *_NETWORKS, "max_prefix", "min_prefix"),
    "HostName": ("ascii", "unicode"),
    "HostNameFormat": (*_FORMAT, "refuse_idn"),
    "HostFormat": _FORMAT,
    "HostPort": ("host", "port"),
    "HostPortFormat": (*_FORMAT, "max_port", "min_port", "refuse_idn", "refuse_no_port"),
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
    "IriFormat": (
        *_FORMAT,
        *_LENGTHS,
        "grammar",
        "refuse_fragment",
        "refuse_relative",
        "schemes",
    ),
    "Mailbox": ("domain", "local_part"),
    "MailboxFormat": (*_FORMAT, *_LENGTHS, "allow_dot_atom_domain", "allow_internationalized"),
    "UriTemplate": ("expand", "level", "variables"),
    "UriTemplateFormat": (*_FORMAT, *_LENGTHS, "max_level"),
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
        IPV4.read("x")
    assert attributes(syntax.value) == {"index", "reason"}
    with pytest.raises(library.InternetConstraintError) as constraint:
        IriFormat(grammar="uri", max_length=1).read("ab")
    assert attributes(constraint.value) == {"bound", "constraint", "count"}
    with pytest.raises(library.PunycodeLimitError) as limit:
        library.decode_punycode("a" * 257)
    assert attributes(limit.value) == {"bound", "index", "limit"}
    with pytest.raises(library.UriTemplateExpansionError) as expansion:
        TEMPLATE.read("{a:1}").expand({"a": ["x"]})
    assert attributes(expansion.value) == {"index", "reason"}
    with pytest.raises(InternetTextError) as unwritable:
        EUI48.write(b"")
    assert attributes(unwritable.value) == {"reason"}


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
        "InternetTextReason",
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
    path = SRC.parent.parent.parent / "pyproject.toml"
    declared = tomllib.loads(path.read_text(encoding="utf-8"))
    assert declared["project"]["dependencies"] == [
        "ltr8-unicode-units>=1.0,<2",
        "ltr8-unicode-identifier>=1.1,<2",
    ]
    assert "allow-direct-references" not in path.read_text(encoding="utf-8")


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


FORMATS: list[type[Any]] = [
    EuiFormat,
    Ipv4AddressFormat,
    Ipv6AddressFormat,
    Ipv4NetworkFormat,
    Ipv6NetworkFormat,
    HostNameFormat,
    HostFormat,
    HostPortFormat,
    MailboxFormat,
    IriFormat,
    UriTemplateFormat,
]


def _pretending(cls: type) -> Any:
    """An object whose ``__class__`` claims ``cls``, which ``isinstance`` believes."""

    class Pretender:
        @property  # type: ignore[misc]
        def __class__(self) -> type:
            return cls

    made = Pretender()
    assert isinstance(made, cls)
    return made


# Each value a caller hands the library, by the type it is told by, and the calls that take it:
# each is refused with the library's own TypeError, and no method of the pretender is asked.
PRETENDED: list[tuple[type, list[Callable[[Any], object]]]] = [
    (
        str,
        [
            *(ask for fmt in (IPV4, NAME, HOST_PORT, MAILBOX, IRI, TEMPLATE) for ask in (
                fmt.read, fmt.try_read, fmt.is_valid, fmt.read_str, fmt.write_str,
                fmt.is_writable_str,
            )),
            library.encode_punycode,
            library.decode_punycode,
            library.try_decode_punycode,
            library.idna_property,
            library.idna_bidi_violation,
            library.idna_character_violation,
            library.idna_has_right_to_left,
            lambda given: EuiFormat(width=given),
            lambda given: IriFormat(grammar=given),
            lambda given: IriFormat(schemes=[given]),
            lambda given: Ipv4AddressFormat(within=[given]),
            lambda given: UriTemplateFormat.STANDARD.read("{a}").expand({"a": given}),
            lambda given: UriTemplateFormat.STANDARD.read("{a}").expand({"a": [given]}),
        ],
    ),
    (bytes, [IPV4.read, IPV4.try_read, IPV4.is_valid, EUI48.write, EUI48.is_writable]),
    (bytearray, [IRI.read, IRI.try_read, EUI48.write]),
    (memoryview, [NAME.read, NAME.is_valid, EUI48.is_writable, parse_ipv4_network]),
    (list, [lambda given: UriTemplateFormat.STANDARD.read("{a}").expand({"a": given})]),
    (dict, [lambda given: UriTemplateFormat.STANDARD.read("{a}").expand({"a": given})]),
    (tuple, [lambda given: IriFormat(schemes=given), lambda given: IPV4.__class__(within=given)]),
    (
        int,
        [
            EUI48.write_int,
            EUI48.is_writable_int,
            IPV4.write_value,
            lambda given: IriFormat(max_length=given),
            lambda given: Ipv4NetworkFormat(min_prefix=given),
        ],
    ),
    (
        bool,
        [
            lambda given: HostNameFormat(refuse_idn=given),
            lambda given: HostPortFormat(refuse_no_port=given),
            lambda given: IriFormat(refuse_fragment=given),
        ],
    ),
    (
        ipaddress.IPv4Address,
        [IPV4.write, IPV4.is_writable, HOST.write, library.address_text, HostPort],
    ),
    (ipaddress.IPv6Address, [IPV6.write, HOST.write, library.address_text]),
    (
        ipaddress.IPv4Network,
        [
            NETWORK4.write,
            NETWORK4.is_writable,
            library.network_text,
            lambda given: Ipv4AddressFormat(within=[given]),
        ],
    ),
    (
        ipaddress.IPv6Network,
        [
            Ipv6NetworkFormat.STANDARD.write,
            library.network_text,
            lambda given: Ipv6AddressFormat(excluding=[given]),
        ],
    ),
    (
        ipaddress.IPv6Interface,
        [library.network_text, lambda given: Ipv6NetworkFormat(within=[given])],
    ),
    (
        ipaddress.IPv4Interface,
        [library.network_text, lambda given: Ipv4AddressFormat(within=[given])],
    ),
    (HostName, [NAME.write, NAME.is_writable, HOST.write, lambda given: HostPort(given, 80)]),
    (HostPort, [HOST_PORT.write, HOST_PORT.is_writable]),
    (Mailbox, [MAILBOX.write, MAILBOX.is_writable]),
    (Iri, [IRI.write, IRI.is_writable]),
    (UriTemplate, [TEMPLATE.write, TEMPLATE.is_writable]),
]  # fmt: skip


@pytest.mark.parametrize(("cls", "asks"), PRETENDED, ids=[cls.__name__ for cls, _ in PRETENDED])
def test_a_type_is_told_by_the_objects_own_type_and_not_by_its_claim(
    cls: type, asks: list[Callable[[Any], object]]
) -> None:
    for ask in asks:
        with pytest.raises(TypeError, match=r"must be|is wanted|holds a|wanted, not") as refused:
            ask(_pretending(cls))
        assert "Pretender" in str(refused.value), (cls, ask, refused.value)


def test_a_value_and_a_format_are_unequal_to_an_object_that_claims_their_class() -> None:
    values: list[Any] = [
        NAME.read("a.b"),
        HOST_PORT.read("a.b:1"),
        MAILBOX.read("a@b.c"),
        IRI.read("s:/a"),
        TEMPLATE.read("{a}"),
        *(fmt.STANDARD for fmt in FORMATS),
    ]
    for value in values:
        pretender = _pretending(type(value))
        assert value.__eq__(pretender) is NotImplemented, type(value)
        assert value != pretender
        assert not value == pretender  # noqa: SIM201
        assert pretender != value
        assert not pretender == value  # noqa: SIM201
        assert hash(value) == hash(value)
        assert value == value  # noqa: PLR0124


@pytest.mark.parametrize("cls", [HostName, HostPort, Iri, Mailbox, UriTemplate, *FORMATS])
def test_no_class_is_subclassed(cls: type) -> None:
    with pytest.raises(TypeError, match="cannot be subclassed"):

        class Sub(cls):  # type: ignore[misc]
            pass


def test_a_value_and_a_format_do_not_change() -> None:
    values: list[Any] = [
        NAME.read("a.example"),
        URI.read("a:b"),
        MAILBOX.read("a@b.example"),
        TEMPLATE.read("{a}"),
        HOST_PORT.read("a:80"),
        *(kind() for kind in FORMATS),
    ]
    for value in values:
        with pytest.raises(AttributeError):
            value.extra = 1
        with pytest.raises(AttributeError):
            del value.__class__
        with pytest.raises(AttributeError):
            value._text = "x"


def test_values_and_formats_pickle_and_compare_by_what_they_hold() -> None:
    values: list[Any] = [
        NAME.read("B\u00fccher.example"),
        URI.read("http://h:80/p?q#f"),
        IRI.read("//h/\u00fc"),
        MAILBOX.read("a@b.example"),
        TEMPLATE.read("{+a}/{b*}"),
        HOST_PORT.read("[::1]:80"),
        HOST.read("192.0.2.1"),
        parse_ipv4_network("10.0.0.1/8"),
        IriFormat(grammar="uri", schemes=["b", "A"], max_length=9000),
        UriTemplateFormat(max_level=2),
        MailboxFormat(allow_dot_atom_domain=True, min_length=3),
        HostPortFormat(refuse_idn=True, refuse_no_port=True, min_port=1, max_port=2),
        HostNameFormat(refuse_idn=True),
        IriFormat(refuse_relative=True, refuse_fragment=True),
        Ipv4NetworkFormat(within=["10.0.0.0/8"], excluding=["10.1.0.0/16"]),
        Ipv6AddressFormat(within=["2001:db8::/32"]),
        EUI64,
        *(kind.STANDARD for kind in FORMATS),
        *(kind.DEFAULT_READ_REFUSAL for kind in FORMATS),
        *(kind.DEFAULT_WRITE_REFUSAL for kind in FORMATS),
    ]
    for value in values:
        again = pickle.loads(pickle.dumps(value))
        assert again == value
        assert hash(again) == hash(value)
        assert repr(again) == repr(value)
    for kind in FORMATS:
        assert pickle.loads(pickle.dumps(kind.DEFAULT_READ_REFUSAL)) is kind.DEFAULT_READ_REFUSAL
        # Each of the library's refusals is shown as the name it is reached by, and evaluates to it.
        for name in ("DEFAULT_READ_REFUSAL", "DEFAULT_WRITE_REFUSAL"):
            assert repr(getattr(kind, name)) == f"{kind.__name__}.{name}"
            assert eval(repr(getattr(kind, name)), vars(library)) is getattr(kind, name)
    assert NAME.read("B\u00dcCHER".lower() + ".example") == NAME.read("xn--bcher-kva.example")
    assert NAME.read("a") != "a"
    assert NAME.read("a.example") != MAILBOX.read("a@b.example")
    # A value's repr is the read that makes it, as 1.0.0's was its parse, and evaluates to it.
    shown = {
        NAME.read("B\u00fccher.example"): "HostNameFormat.STANDARD.read('b\\xfccher.example')",
        MAILBOX.read("a@b.example"): "MailboxFormat.STANDARD.read('a@b.example')",
        TEMPLATE.read("{a}"): "UriTemplateFormat.STANDARD.read('{a}')",
        HOST_PORT.read("a:1"): "HostPort(HostNameFormat.STANDARD.read('a'), 1)",
        HOST_PORT.read("[::1]"): "HostPort(IPv6Address('::1'), None)",
        IRI.read("s:/x"): "Iri('s:/x')",
    }
    for value, text in shown.items():
        assert repr(value) == text
        if not isinstance(value, Iri):
            assert eval(text, vars(library) | vars(ipaddress)) == value


def test_resolved_options_make_one_format() -> None:
    assert IriFormat(max_length=8192) == IriFormat()
    assert IriFormat(min_length=0, refuse_relative=False, grammar="iri") == IriFormat()
    assert IriFormat(schemes=["b", "A", "a"]) == IriFormat(schemes=("a", "B"))
    assert URI != IRI
    assert IriFormat(max_length=9000) != IriFormat()
    assert IriFormat(schemes=["a"]) != IriFormat(schemes=["b"])
    assert IriFormat(refuse_fragment=True) != IriFormat()
    assert IriFormat(refuse_relative=True) != IriFormat(refuse_fragment=True)
    assert HostPortFormat(min_port=1) != HostPortFormat(min_port=2)
    assert MailboxFormat(allow_internationalized=True) != MailboxFormat()
    assert Ipv4AddressFormat(within=["10.0.0.0/8"]) != Ipv4AddressFormat()
    assert hash(IriFormat(schemes=["b", "a"])) == hash(IriFormat(schemes=["a", "b"]))
    assert UriTemplateFormat(max_level=4, max_length=8192) == UriTemplateFormat()
    assert HostPortFormat(refuse_idn=False, refuse_no_port=False) == HostPortFormat()
    assert HostPortFormat(refuse_idn=True) != HostPortFormat(refuse_no_port=True)
    assert HostNameFormat(refuse_idn=False) == HostNameFormat()
    assert repr(HostPortFormat(refuse_no_port=True)) == "HostPortFormat(refuse_no_port=True)"
    assert repr(IriFormat(refuse_fragment=True)) == "IriFormat(refuse_fragment=True)"
    assert MailboxFormat(allow_dot_atom_domain=False) == MailboxFormat()
    assert MailboxFormat(allow_dot_atom_domain=True, max_length=1024) == MailboxFormat(
        allow_dot_atom_domain=True
    )
    network = Ipv4NetworkFormat(within=["10.0.0.0/8", "10.0.0.0/8", "9.0.0.0/8"])
    assert network == Ipv4NetworkFormat(within=["9.0.0.0/8", "10.0.0.0/8"])
    assert Ipv4AddressFormat(excluding=[]) == Ipv4AddressFormat()
    assert EuiFormat(width="eui48") == EUI48 != EUI64
    assert repr(IriFormat(max_length=9000)) == "IriFormat(max_length=9000)"
    assert repr(URI) == "IriFormat(grammar='uri')"
    assert repr(IriFormat()) == "IriFormat()"
    assert {IriFormat(), IriFormat(max_length=8192)} == {IriFormat()}
    # The library's refusals given by name are no refusals of the caller's.
    given = IriFormat(
        read_refusal=IriFormat.DEFAULT_READ_REFUSAL, write_refusal=IriFormat.DEFAULT_WRITE_REFUSAL
    )
    assert given == IRI
    assert repr(given) == "IriFormat()"
    # A format is equal only to a format of its own class.
    assert Ipv4AddressFormat() != Ipv6AddressFormat()
    assert HostFormat() == HOST


_LOOSE: Any = library


@pytest.mark.parametrize(
    ("make", "error"),
    [
        (lambda: _LOOSE.IriFormat(max_length="8"), TypeError),
        (lambda: _LOOSE.IriFormat(max_length=True), TypeError),
        (lambda: _LOOSE.IriFormat(max_length=1.5), TypeError),
        (lambda: _LOOSE.IriFormat(schemes="http"), TypeError),
        (lambda: _LOOSE.IriFormat(schemes=[b"http"]), TypeError),
        (lambda: _LOOSE.IriFormat(schemes=[1]), TypeError),
        (lambda: _LOOSE.IriFormat(refuse_relative=1), TypeError),
        (lambda: _LOOSE.IriFormat(refuse_relative="no"), TypeError),
        (lambda: _LOOSE.IriFormat(refuse_fragment=0), TypeError),
        # The options of 1.0 are gone, with no alias.
        (lambda: _LOOSE.IriFormat(allow_relative=False), TypeError),
        (lambda: _LOOSE.IriFormat(allow_fragment=False), TypeError),
        (lambda: _LOOSE.HostNameFormat(allow_idn=False), TypeError),
        (lambda: _LOOSE.HostPortFormat(allow_idn=False), TypeError),
        (lambda: _LOOSE.HostPortFormat(allow_no_port=False), TypeError),
        (lambda: _LOOSE.IriFormat(grammar="URI"), ValueError),
        (lambda: _LOOSE.IriFormat(grammar=None), TypeError),
        (lambda: _LOOSE.IriFormat(max_length=65537), ValueError),
        (lambda: _LOOSE.IriFormat(min_length=-1), ValueError),
        (lambda: _LOOSE.IriFormat(schemes=[]), ValueError),
        (lambda: _LOOSE.IriFormat(read_refusal=object()), TypeError),
        (lambda: _LOOSE.IriFormat(write_refusal=object()), TypeError),
        (lambda: _LOOSE.IriFormat(refuse_relative=True, extra=True), TypeError),
        (lambda: _LOOSE.IriFormat(True), TypeError),
        (lambda: _LOOSE.UriTemplateFormat(max_level=0), ValueError),
        (lambda: _LOOSE.UriTemplateFormat(max_level=True), TypeError),
        (lambda: _LOOSE.MailboxFormat(max_length=5), ValueError),
        (lambda: _LOOSE.MailboxFormat(allow_dot_atom_domain=True, max_length=8193), ValueError),
        (lambda: _LOOSE.HostPortFormat(min_port=65536), ValueError),
        (lambda: _LOOSE.HostPortFormat(min_port=5, max_port=4), ValueError),
        (lambda: _LOOSE.HostPortFormat(min_port=2.0), TypeError),
        (lambda: _LOOSE.HostNameFormat(refuse_idn=0), TypeError),
        (lambda: _LOOSE.HostPortFormat(refuse_idn=1), TypeError),
        (lambda: _LOOSE.HostPortFormat(refuse_no_port="yes"), TypeError),
        (lambda: _LOOSE.Ipv4AddressFormat(within="10.0.0.0/8"), TypeError),
        (lambda: _LOOSE.Ipv4AddressFormat(within=[b"10.0.0.0/8"]), TypeError),
        (lambda: _LOOSE.Ipv4AddressFormat(within=[]), ValueError),
        (lambda: _LOOSE.Ipv4AddressFormat(within=["::/0"]), ValueError),
        (lambda: _LOOSE.Ipv4AddressFormat(within=[1]), TypeError),
        (lambda: _LOOSE.Ipv4NetworkFormat(min_prefix=33), ValueError),
        (lambda: _LOOSE.Ipv4NetworkFormat(min_prefix=5, max_prefix=4), ValueError),
        (lambda: _LOOSE.Ipv6NetworkFormat(max_prefix=-1), ValueError),
        (lambda: _LOOSE.Ipv6NetworkFormat(max_prefix=True), TypeError),
        (lambda: _LOOSE.EuiFormat(width="eui32"), ValueError),
        (lambda: _LOOSE.EuiFormat(width=48), TypeError),
    ],
)
def test_options_that_make_no_format(make: Callable[[], object], error: type[Exception]) -> None:
    with pytest.raises(error):
        make()


@pytest.mark.parametrize(
    "make",
    [
        lambda: _LOOSE.HostNameFormat(read_refusal=object()),
        lambda: _LOOSE.IriFormat(max_length=-1),
        lambda: _LOOSE.MailboxFormat(max_length=5),
        lambda: _LOOSE.EuiFormat(width="eui32"),
    ],
)
def test_a_format_its_constructor_refused_has_a_repr_that_raises_nothing(
    make: Callable[[], object],
) -> None:
    with pytest.raises((TypeError, ValueError)) as raised:
        make()
    # The half-made format is left in the constructor's frame, where a traceback that shows its
    # locals asks for its repr.
    frames = [frame for frame, _ in traceback.walk_tb(raised.value.__traceback__)]
    (made,) = [frame.f_locals["self"] for frame in frames if frame.f_code.co_name == "__init__"]
    assert repr(made) == f"<{type(made).__name__}, not made>"
    shown = "".join(
        traceback.TracebackException.from_exception(raised.value, capture_locals=True).format()
    )
    assert "repr() failed" not in shown
    assert f"self = <{type(made).__name__}, not made>" in shown


class Uncallable:
    """A refusal whose methods are attributes of the right names that no one can call."""

    syntax = 1
    length = "length"
    constraint = None
    bound = 2


def test_a_refusal_whose_method_is_no_callable_makes_no_format() -> None:
    with pytest.raises(TypeError, match="read_refusal has no method syntax"):
        _LOOSE.IriFormat(read_refusal=Uncallable())
    with pytest.raises(TypeError, match="write_refusal has no method syntax"):
        _LOOSE.UriTemplateFormat(write_refusal=Uncallable())


@pytest.mark.parametrize(
    ("kind", "name", "unset"),
    [
        (HostNameFormat, "refuse_idn", False),
        (HostPortFormat, "refuse_idn", False),
        (HostPortFormat, "refuse_no_port", False),
        (MailboxFormat, "allow_dot_atom_domain", False),
        (MailboxFormat, "allow_internationalized", False),
        (IriFormat, "refuse_relative", False),
        (IriFormat, "refuse_fragment", False),
    ],
)
def test_a_boolean_option_of_none_is_unset_as_in_1_0(kind: Any, name: str, unset: bool) -> None:
    fmt = kind(**{name: None})
    assert fmt == kind() == kind(**{name: unset})
    assert getattr(fmt, name) is unset
    assert repr(fmt) == f"{kind.__name__}()"
    assert kind(**{name: not unset}) != fmt
    for wrong in (0, 1, "yes", 1.0):
        with pytest.raises(TypeError, match=f"{name} must be a bool"):
            kind(**{name: wrong})


class Liar(str):
    """A ``str`` that says it equals every other, and hashes as a name the format holds."""

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False

    def __hash__(self) -> int:
        return hash(self.claims)

    claims = "eui48"


class LiarIri(Liar):
    claims = "iri"


def test_a_named_option_is_judged_as_a_plain_str_and_held_as_one() -> None:
    # A subclass whose ``__eq__`` and ``__hash__`` lie is judged by its own characters.
    with pytest.raises(ValueError, match="width is neither"):
        _LOOSE.EuiFormat(width=Liar("zzz"))
    with pytest.raises(ValueError, match="grammar is neither"):
        _LOOSE.IriFormat(grammar=LiarIri("zzz"))
    # One whose characters name an option makes the format of it, and holds a plain str.
    wide = _LOOSE.EuiFormat(width=Liar("eui64"))
    assert type(wide.width) is str
    assert wide.width == "eui64"
    assert wide == EUI64
    assert wide.read("00-00-00-00-00-00-00-01") == bytes(7) + b"\x01"
    uri = _LOOSE.IriFormat(grammar=LiarIri("uri"))
    assert type(uri.grammar) is str
    assert uri == URI
    assert repr(uri) == "IriFormat(grammar='uri')"
    # The names of a set are held the same way.
    schemes = IriFormat(schemes=[Liar("HTTP"), LiarIri("Ftp")]).schemes
    assert schemes == ("ftp", "http")
    assert schemes is not None
    assert all(type(scheme) is str for scheme in schemes)


def test_a_zone_identifier_is_refused_wherever_a_value_is_taken() -> None:
    zoned = ipaddress.IPv6Address("fe80::1%eth0")
    for take in (
        lambda: address_text(zoned),
        lambda: HOST.write(zoned),
        lambda: HostPort(zoned),
        lambda: IPV6.write(zoned),
        lambda: Ipv6AddressFormat(within=["fe80::/10"]).write(zoned),
    ):
        with pytest.raises(ValueError, match="zone identifier"):
            take()
    assert not IPV6.is_writable(zoned)
    assert not HOST.is_writable(zoned)
    with pytest.raises(InternetTextError) as raised:
        IPV6.write(zoned)
    assert raised.value.reason == "SCOPED_ADDRESS"
    assert "eth0" not in f"{raised.value!s}{raised.value!r}"
    for text in ("fe80::1%eth0", "fe80::1%", "[fe80::1%25eth0]", "::1%a b"):
        assert IPV6.try_read(text) is None
        assert HOST.try_read(text) is None
        assert HOST_PORT.try_read(text) is None


# Where ``ipaddress`` takes a text that the library refuses, on every Python that is tested.
IPADDRESS_TAKES = [
    (ipaddress.IPv6Address, IPV6.try_read, "::1%eth0"),
    (ipaddress.IPv6Address, IPV6.try_read, "fe80::1%0"),
    (ipaddress.IPv6Address, IPV6.try_read, "::1%a b"),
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


def test_a_network_with_host_bits_is_an_interface_and_a_format_answers_a_network() -> None:
    read = parse_ipv4_network("10.1.2.3/8")
    assert type(read) is ipaddress.IPv4Interface
    assert str(read.ip) == "10.1.2.3"
    assert read.network.prefixlen == 8
    answered = NETWORK4.read("10.0.0.0/8")
    assert type(answered) is ipaddress.IPv4Network
    assert library.network_text(read) == "10.1.2.3/8"
    assert library.network_text(answered) == "10.0.0.0/8"
    assert type(parse_ipv6_network("::1/64")) is ipaddress.IPv6Interface
    assert NETWORK4.write(answered) == "10.0.0.0/8"
    with pytest.raises(library.NetworkConstraintError) as raised:
        NETWORK4.read("10.1.2.3/8")
    assert raised.value.constraint == "ZERO_HOST_BITS"


def test_the_host_is_asked_by_its_own_type_and_the_writer_is_the_standards() -> None:
    assert type(IPV4.read("1.2.3.4")) is ipaddress.IPv4Address
    assert type(IPV6.read("::1")) is ipaddress.IPv6Address
    # The mapped prefix alone is a dotted quad, and the text is lower case, on every Python.
    for text, written in (
        ("::FFFF:1.2.3.4", "::ffff:1.2.3.4"),
        ("64:ff9b::1.2.3.4", "64:ff9b::102:304"),
        ("1:0:0:2:0:0:0:3", "1:0:0:2::3"),
        ("1:0:2:0:3:0:4:5", "1:0:2:0:3:0:4:5"),
        ("1:2:3:4:5:6:0:0", "1:2:3:4:5:6::"),
        ("1:0:3:4:5:6:7:8", "1:0:3:4:5:6:7:8"),
    ):
        assert IPV6.write(IPV6.read(text)) == written == address_text(IPV6.read(text))
        assert IPV6.write_value(int(IPV6.read(text))) == written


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
    assert IPV4.read(Lying("1.2.3.4")) == ipaddress.IPv4Address("1.2.3.4")
    assert IPV4.is_valid(Lying("1.2.3.4"))
    assert NAME.read(Lying("B\u00fccher.example")).unicode == "b\u00fccher.example"
    assert URI.read(Lying("http://h/p")).path == "/p"
    assert MAILBOX.read(Lying("a@b.example")).domain == "b.example"
    assert TEMPLATE.read(Lying("{a}")).variables == ("a",)
    assert type(URI.read(Lying("http://h/p")).path) is str
    assert TEMPLATE.read("{a}").expand({"a": Lying("\u00e9")}) == "%C3%A9"
    for answered in (URI.read_str(Lying("http://h/p")), URI.write_str(Lying("http://h/p"))):
        assert type(answered) is str
        assert answered == "http://h/p"
    with pytest.raises(InternetSyntaxError) as raised:
        IPV4.read(Lying("1.2.3.x"))
    assert raised.value.index == 6
    assert "lie" not in str(raised.value)


# The methods of ``str`` and ``bytes`` that a subclass may override and a read might ask.
ASKED = (
    "__buffer__",
    "__len__",
    "__iter__",
    "__getitem__",
    "__contains__",
    "__str__",
    "__bytes__",
    "__eq__",
    "__ne__",
    "__hash__",
    "__add__",
    "__mod__",
    "__format__",
    "count",
    "decode",
    "encode",
    "endswith",
    "find",
    "hex",
    "index",
    "isascii",
    "lower",
    "casefold",
    "partition",
    "replace",
    "rfind",
    "split",
    "startswith",
    "strip",
    "translate",
    "upper",
)


def _asked(name: str) -> Callable[..., Any]:
    def ask(self: object, *args: object, **kwargs: object) -> Any:
        raise AssertionError(f"{type(self).__name__}.{name} was asked")

    return ask


class HostileStr(str):
    """A ``str`` whose own methods each fail the test where a read, a write or a check asks."""

    locals().update({name: _asked(name) for name in ASKED if hasattr(str, name)})


class HostileBytes(bytes):
    """The same of ``bytes``, read through its buffer alone."""

    locals().update({name: _asked(name) for name in ASKED if hasattr(bytes, name)})


# Each format, by its own reads, checks and writes of a text, with a text it reads and one it
# refuses, and a range of each.
HOSTILE_TEXTS: list[tuple[Any, tuple[str, ...]]] = [
    (EUI48, ("00-11-22-33-44-55", "00-11-22-33-44-5x")),
    (IPV4, ("1.2.3.4", "1.2.3.x")),
    (IPV6, ("::1.2.3.4", "::g")),
    (NETWORK4, ("10.0.0.0/8", "10.0.0.1/8")),
    (Ipv6NetworkFormat(max_prefix=8), ("::/0", "::/9")),
    (Ipv4AddressFormat(within=["10.0.0.0/8"]), ("10.1.1.1", "11.1.1.1")),
    (NAME, ("B\u00fccher.example", "a..b")),
    (HostNameFormat(refuse_idn=True), ("a.example", "xn--bcher-kva.example")),
    (HOST, ("[::1]", "[::1")),
    (HOST_PORT, ("a:80", "a:99999")),
    (HostPortFormat(min_port=100), ("a:100", "a:99")),
    (HostPortFormat(refuse_idn=True, refuse_no_port=True), ("a:1", "a:")),
    (MAILBOX, ("a@b.example", "a@")),
    (MailboxFormat(allow_dot_atom_domain=True, max_length=6), ("a@b.c", "a@b.cde")),
    (URI, ("http://h/p", "http://h/\u00e9")),
    (IriFormat(schemes=["x"], max_length=8), ("x:/a", "y:/a")),
    (TEMPLATE, ("{a}", "{a")),
    (UriTemplateFormat(max_level=1), ("{a}", "{+a}")),
]


def _answer(ask: Callable[[Any], object], text: object) -> object:
    """What a read or a write answers, or the class and the ``args`` of its refusal."""
    try:
        return ask(text)
    except (InternetError, InternetTextError) as refusal:
        return type(refusal), refusal.args


def test_no_method_of_a_str_subclass_is_asked_by_a_read_a_write_or_a_check() -> None:
    for fmt, texts in HOSTILE_TEXTS:
        for text in texts:
            given = HostileStr(text)
            for ask in (fmt.try_read, fmt.try_read_str, fmt.is_valid):
                assert ask(given) == ask(text)
                assert ask(given, 1, 4) == ask(text, 1, 4)
            assert fmt.is_writable_str(given) == fmt.is_writable_str(text)
            for ask in (fmt.read, fmt.read_str, fmt.write_str):
                assert _answer(ask, given) == _answer(ask, text)
    statics: tuple[tuple[Callable[[str], object], str], ...] = (
        (parse_ipv4_network, "10.0.0.1/8"),
        (parse_ipv6_network, "::1/64"),
        (library.decode_punycode, "bcher-kva"),
        (library.encode_punycode, "b\u00fccher"),
        (idna_property, "\u00fc"),
        (idna_character_violation, "a\u200d"),
        (idna_has_right_to_left, "\u05d0"),
        (idna_bidi_violation, "\u05d0a"),
    )
    for static, text in statics:
        assert static(HostileStr(text)) == static(text)
    for quiet, text in (
        (library.try_parse_ipv4_network, "10.0.0.1/x"),
        (library.is_ipv6_network, "::1/64"),
        (library.try_decode_punycode, "bcher-kva"),
    ):
        assert quiet(HostileStr(text)) == quiet(text)
    # A network option given as text is read by its own characters too.
    within = Ipv4AddressFormat(within=[HostileStr("10.0.0.0/8")])
    assert within == Ipv4AddressFormat(within=["10.0.0.0/8"])


# The methods of an ``int`` that a write could ask of one an address or a network holds.
INT_ASKED = (
    "__abs__", "__add__", "__and__", "__bool__", "__eq__", "__float__", "__floordiv__",
    "__format__", "__ge__", "__gt__", "__index__", "__int__", "__invert__", "__le__",
    "__lshift__", "__lt__", "__mod__", "__mul__", "__ne__", "__neg__", "__or__", "__pos__",
    "__radd__", "__rand__", "__repr__", "__rlshift__", "__ror__", "__rrshift__", "__rshift__",
    "__rsub__", "__str__", "__sub__", "__truediv__", "__xor__", "bit_count", "bit_length",
    "to_bytes",
)  # fmt: skip


class HostileInt(int):
    """An ``int`` whose own methods each fail the test where a write or a check asks."""

    locals().update({name: _asked(name) for name in INT_ASKED})
    __hash__ = int.__hash__


def _holding(value: Any, **slots: object) -> Any:
    """The host's value with its slots set to what a caller's subclass of ``int`` would leave."""
    for slot, held in slots.items():
        setattr(value, slot, held)
    return value


def test_the_bits_and_the_prefix_length_a_host_value_holds_are_read_as_plain_ints() -> None:
    # The host keeps the int an address or a network was made of, a caller's subclass among them,
    # and its own ``packed``, ``str`` and ``prefixlen`` would ask that int's methods.
    a4 = _holding(ipaddress.IPv4Address("1.2.3.4"), _ip=HostileInt(0x01020304))
    a6 = _holding(ipaddress.IPv6Address("::1"), _ip=HostileInt(1))
    n4 = _holding(ipaddress.IPv4Network("10.0.0.0/8"), _prefixlen=HostileInt(8))
    _holding(n4.network_address, _ip=HostileInt(0x0A000000))
    n6 = _holding(ipaddress.IPv6Network("2001:db8::/32"), _prefixlen=HostileInt(32))
    _holding(n6.network_address, _ip=HostileInt(0x20010DB8 << 96))
    i4 = _holding(ipaddress.IPv4Interface("10.0.0.1/8"), _ip=HostileInt(0x0A000001))
    _holding(i4.network, _prefixlen=HostileInt(8))
    _holding(i4.network.network_address, _ip=HostileInt(0x0A000000))
    for fmt, value, text in (
        (IPV4, a4, "1.2.3.4"),
        (Ipv4AddressFormat(within=["1.0.0.0/8"]), a4, "1.2.3.4"),
        (IPV6, a6, "::1"),
        (HOST, a4, "1.2.3.4"),
        (HOST, a6, "::1"),
        (NETWORK4, n4, "10.0.0.0/8"),
        (Ipv6NetworkFormat(min_prefix=16), n6, "2001:db8::/32"),
    ):
        assert fmt.write(value) == text
        assert fmt.is_writable(value)
    assert library.address_text(a4) == "1.2.3.4"
    assert library.address_text(a6) == "::1"
    assert library.network_text(n4) == "10.0.0.0/8"
    assert library.network_text(n6) == "2001:db8::/32"
    assert library.network_text(i4) == "10.0.0.1/8"
    assert Ipv4AddressFormat(within=[n4]) == Ipv4AddressFormat(within=["10.0.0.0/8"])
    assert Ipv4AddressFormat(excluding=[i4]) == Ipv4AddressFormat(excluding=["10.0.0.0/8"])
    # A slot outside the family's range is refused as bits given out of range are, and one that
    # holds no int as a wrong type is.
    for refused, kind in (
        (_holding(ipaddress.IPv4Address(0), _ip=1 << 32), ValueError),
        (_holding(ipaddress.IPv4Address(0), _ip=-1), ValueError),
        (_holding(ipaddress.IPv4Address(0), _ip="1"), TypeError),
    ):
        for ask in (IPV4.write, IPV4.is_writable, library.address_text):
            with pytest.raises(kind, match=r"^the address"):
                ask(refused)
    # A slot that holds an object claiming the class it is not is refused as one of another type.
    claiming = _holding(ipaddress.IPv4Address(0), _ip=_pretending(int))
    for ask in (IPV4.write, IPV4.is_writable, library.address_text):
        with pytest.raises(TypeError, match=r"^the address holds a Pretender, and no int$"):
            ask(claiming)
    pretended = _holding(ipaddress.IPv4Network("10.0.0.0/8"), _prefixlen=_pretending(int))
    with pytest.raises(TypeError, match=r"^the network holds a Pretender, and no prefix length$"):
        NETWORK4.write(pretended)
    posing = _holding(
        ipaddress.IPv4Network("10.0.0.0/8"), network_address=_pretending(ipaddress.IPv4Address)
    )
    posing_asks: list[Callable[[Any], object]] = [NETWORK4.write, library.network_text]
    for posing_ask in posing_asks:
        with pytest.raises(
            TypeError, match=r"^an (IPv4Address|address) is wanted, not a Pretender$"
        ):
            posing_ask(posing)
    for length in (33, -1):
        outside = _holding(ipaddress.IPv4Network("10.0.0.0/8"), _prefixlen=length)
        for outside_ask in (NETWORK4.write, NETWORK4.is_writable, library.network_text):
            with pytest.raises(
                ValueError, match=r"^the network's prefix length is outside 0 to 32"
            ):
                outside_ask(outside)
    wide = _holding(ipaddress.IPv4Network("10.0.0.0/8"), _prefixlen=33)
    network_asks: list[Callable[[Any], object]] = [
        NETWORK4.write,
        NETWORK4.is_writable,
        library.network_text,
    ]
    for network_ask in network_asks:
        with pytest.raises(ValueError, match=r"^the network's prefix length is outside 0 to 32"):
            network_ask(wide)


class _Claiming:
    """Mixed into a host's address, so that its ``__class__`` claims ``claimed``."""

    claimed: type = object

    @property  # type: ignore[misc]
    def __class__(self) -> type:
        return self.claimed


class V4ClaimingV6(_Claiming, ipaddress.IPv4Address):
    claimed = ipaddress.IPv6Address


class V6ClaimingName(_Claiming, ipaddress.IPv6Address):
    claimed = HostName


def test_a_host_and_port_of_an_ipv4_and_an_ipv6_address_of_the_same_bits_are_unequal() -> None:
    # A host and port holds an address as its family and its bits, as the host's ``__eq__`` has
    # it: the same bits of the two families are two hosts.
    for bits in (0, 1, 2**32 - 1):
        four = HostPort(ipaddress.IPv4Address(bits), 1)
        six = HostPort(ipaddress.IPv6Address(bits), 1)
        assert four != six
        assert (four == six) is False
        assert len({four, six}) == 2
        keyed = {four: "four", six: "six"}
        assert keyed[four] == "four"
        assert keyed[six] == "six"
        assert repr(four) == f"HostPort(IPv4Address('{ipaddress.IPv4Address(bits)}'), 1)"
        assert (
            repr(six)
            == f"HostPort(IPv6Address('{library.address_text(ipaddress.IPv6Address(bits))}'), 1)"
        )
        assert four == HostPort(ipaddress.IPv4Address(bits), 1)
        assert six == HostPort(ipaddress.IPv6Address(bits), 1)


def test_a_host_and_port_tells_its_host_by_its_own_type() -> None:
    # An IPv4 address whose ``__class__`` claims IPv6 is written unbracketed, as the address it
    # is; and an IPv6 address with a zone whose ``__class__`` claims a host name is refused for
    # its zone when the host and port is made, as any zoned address is.
    claims_six: Any = V4ClaimingV6("1.2.3.4")
    assert isinstance(claims_six, ipaddress.IPv6Address)
    assert str(HostPort(claims_six, 80)) == "1.2.3.4:80"
    assert HOST_PORT.write(HostPort(claims_six, 80)) == "1.2.3.4:80"
    claims_name: Any = V6ClaimingName("fe80::1%eth0")
    assert isinstance(claims_name, HostName)
    with pytest.raises(ValueError, match=r"zone identifier"):
        HostPort(claims_name, 80)
    with pytest.raises(TypeError, match=r"^a host is wanted, not a Pretender$"):
        HostPort(_pretending(HostName), 80)


class V4ClaimingInterface(_Claiming, ipaddress.IPv4Address):
    claimed = ipaddress.IPv4Interface


class V6ClaimingInterface(_Claiming, ipaddress.IPv6Address):
    claimed = ipaddress.IPv6Interface


class V6ClaimingV4(_Claiming, ipaddress.IPv6Address):
    claimed = ipaddress.IPv4Address


class V4ClaimingName(_Claiming, ipaddress.IPv4Address):
    claimed = HostName


class Net6ClaimingNet4(_Claiming, ipaddress.IPv6Network):
    claimed = ipaddress.IPv4Network


class Interface6ClaimingInterface4(_Claiming, ipaddress.IPv6Interface):
    claimed = ipaddress.IPv4Interface


class ListClaimingStr(_Claiming, list[str]):
    claimed = str


class IntClaimingBool(_Claiming, int):
    claimed = bool


class BytesClaimingStr(_Claiming, bytes):
    claimed = str


class HostileBytesClaimingStr(_Claiming, HostileBytes):
    claimed = str


def test_an_object_of_one_type_that_claims_another_is_taken_as_what_it_is() -> None:
    # Each is of a type the library takes, and its ``__class__`` claims another: each check of
    # its type, told by ``isinstance``, would take it as what it claims.
    assert IPV4.write(V4ClaimingInterface("1.2.3.4")) == "1.2.3.4"
    assert IPV6.write(V6ClaimingInterface("::1")) == "::1"
    assert library.address_text(V6ClaimingV4("::1")) == "::1"
    assert library.network_text(Net6ClaimingNet4("2001:db8::/64")) == "2001:db8::/64"
    assert library.network_text(Interface6ClaimingInterface4("2001:db8::1/64")) == "2001:db8::1/64"
    assert str(HostPort(V4ClaimingName("1.2.3.4"), 80)) == "1.2.3.4:80"
    networks = ListClaimingStr(["10.0.0.0/8"])
    assert Ipv4AddressFormat(within=networks) == Ipv4AddressFormat(within=["10.0.0.0/8"])
    assert IriFormat(schemes=ListClaimingStr(["http"])).schemes == ("http",)
    assert TEMPLATE.read("{a}").expand({"a": ListClaimingStr(["x", "y"])}) == "x,y"
    assert EUI48.write_int(IntClaimingBool(5)) == "00-00-00-00-00-05"
    assert IriFormat(max_length=IntClaimingBool(10)).max_length == 10
    # Octets whose ``__class__`` claims a ``str`` are read as octets: their index counts octets,
    # their count is taken through ``bytes``'s buffer, and a host's cause is found among them.
    assert IPV4.read(BytesClaimingStr(b"1.2.3.4")) == ipaddress.IPv4Address("1.2.3.4")
    assert parse_ipv4_network(BytesClaimingStr(b"10.0.0.1/8")) == ipaddress.IPv4Interface(
        "10.0.0.1/8"
    )
    assert library.is_ipv4_network(BytesClaimingStr(b"10.0.0.1/8"))
    with pytest.raises(library.IriSyntaxError) as at_octet:
        IRI.read(BytesClaimingStr("s:/\u00e9 ".encode()))
    assert at_octet.value.index == 5
    with pytest.raises(library.IriConstraintError) as counted:
        IriFormat(max_length=3).read(HostileBytesClaimingStr(b"s:/abc"))
    assert counted.value.count == 6
    with pytest.raises(library.HostPortSyntaxError) as host_refused:
        HOST_PORT.read(BytesClaimingStr(b"[::g]:80"))
    assert host_refused.value.__cause__ is not None
    # An object that claims a ``str`` and is none is refused with the message of the call it is
    # given to, and not of a later check.
    with pytest.raises(TypeError, match=r"^the text must be a str, not Pretender$"):
        IPV4.write_str(_pretending(str))
    either = r"^the text must be a str, bytes, a bytearray or a memoryview, not Pretender$"
    for network_read in (parse_ipv4_network, library.is_ipv4_network):
        with pytest.raises(TypeError, match=either):
            network_read(_pretending(str))


def _unset(cls: type) -> Any:
    """A value of the host's type made past its constructor: it holds no slot."""
    return object.__new__(cls)


def test_a_host_value_that_holds_no_slot_is_a_type_error_with_no_context() -> None:
    # The host raises an AttributeError reading such a value; the library reads the one slot,
    # and refuses what holds none as it refuses a slot that holds no int.
    v4, v6 = _unset(ipaddress.IPv4Address), _unset(ipaddress.IPv6Address)
    n4, n6 = _unset(ipaddress.IPv4Network), _unset(ipaddress.IPv6Network)
    i4, i6 = _unset(ipaddress.IPv4Interface), _unset(ipaddress.IPv6Interface)
    within4, within6 = Ipv4AddressFormat(within=["0.0.0.0/0"]), Ipv6AddressFormat(within=["::/0"])
    net6 = Ipv6NetworkFormat.STANDARD
    asks: list[tuple[Callable[[Any], object], Any]] = [
        *((ask, v4) for ask in (IPV4.write, IPV4.is_writable, within4.write, within4.is_writable)),
        *((ask, v6) for ask in (IPV6.write, IPV6.is_writable, within6.write, within6.is_writable)),
        *((ask, address) for address in (v4, v6) for ask in (
            library.address_text, HOST.write, HOST.is_writable, HostPort,
        )),
        *((ask, n4) for ask in (library.network_text, NETWORK4.write, NETWORK4.is_writable)),
        *((ask, n6) for ask in (library.network_text, net6.write, net6.is_writable)),
        (lambda network: Ipv4NetworkFormat(within=[network]), n4),
        (lambda network: Ipv6NetworkFormat(within=[network]), n6),
        *((library.network_text, interface) for interface in (i4, i6)),
        (lambda interface: Ipv4AddressFormat(within=[interface]), i4),
        (lambda interface: Ipv6AddressFormat(within=[interface]), i6),
    ]  # fmt: skip
    assert len(asks) == 28
    held_nothing = r"^the (address|network) holds (nothing|no address)"
    for ask, value in asks:
        # An interface is refused for the network it holds, and not for a slot of none read after.
        unset_interface = value is i4 or value is i6
        held = r"^the interface holds no network$" if unset_interface else held_nothing
        with pytest.raises(TypeError, match=held) as refused:
            ask(value)
        assert refused.value.__context__ is None
        assert refused.value.__cause__ is None
    # A network that holds its address but no prefix length is refused for the prefix length.
    no_length = _unset(ipaddress.IPv4Network)
    no_length.network_address = ipaddress.IPv4Address("10.0.0.0")
    with pytest.raises(TypeError, match=r"^the network holds nothing, and no prefix length$"):
        library.network_text(no_length)


# A caller's subclass of each of the host's six types, which records and refuses each thing the
# library could ask of it once armed: an attribute, a special method, a property of the host's
# own or a lookup of its instance dict. The library reads what the value holds from the host's
# storage, and asks none of them.

ASKED_OF_HOST = (
    "__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__", "__hash__", "__repr__", "__str__",
    "__format__", "__int__", "__index__", "__bool__", "__reduce__", "__reduce_ex__",
    "__contains__", "__iter__", "__getattr__",
)  # fmt: skip
_ASKS: list[str] = []


class _Asked(Exception):
    """What a liar raises, once armed, at whatever the library asks of it."""


def _recorded(name: str) -> Callable[..., Any]:
    def ask(self: object, *args: object, **kwargs: object) -> Any:
        if type(self).armed:  # type: ignore[attr-defined]
            _ASKS.append(name)
            raise _Asked(name)
        return getattr(super(type(self), self), name)(*args, **kwargs)

    return ask


def _attribute_liar(base: type) -> Any:
    """A subclass whose ``__getattribute__`` and special methods each record and refuse."""

    class AttributeLiar(base):  # type: ignore[misc]
        armed = False

        def __getattribute__(self, name: str) -> Any:
            if type(self).armed:
                _ASKS.append(name)
                raise _Asked(name)
            return super().__getattribute__(name)

        locals().update({name: _recorded(name) for name in ASKED_OF_HOST if hasattr(base, name)})

    return AttributeLiar


class _Lie:
    """A data descriptor over the host's storage of one name, which records and refuses, armed."""

    def __init__(self, name: str, read: Callable[[Any], Any], write: Callable[[Any, Any], Any]):
        self.name, self.read, self.write = name, read, write

    def __get__(self, value: Any, owner: object = None) -> Any:
        if value is None:
            return self
        if type(value).armed:
            _ASKS.append(self.name)
            raise _Asked(self.name)
        return self.read(value)

    def __set__(self, value: Any, held: Any) -> None:
        self.write(value, held)


def _field_of(fields: Callable[[Any], Any], name: str, value: Any) -> Any:
    return fields(value)[name]


def _set_field(fields: Callable[[Any], Any], name: str, value: Any, held: Any) -> None:
    fields(value)[name] = held


def _descriptor_liar(base: type) -> Any:
    """A subclass with a property of each name the host keeps a value's fields under."""
    lies: dict[str, Any] = {"armed": False}
    for owner in base.__mro__:
        for name in ("_ip", "_scope_id"):
            if name in vars(owner) and name not in lies:
                slot = vars(owner)[name]
                lies[name] = _Lie(name, slot.__get__, slot.__set__)
    if "__dict__" in vars(base):
        fields = vars(base)["__dict__"].__get__
        for name in ("network_address", "network", "netmask", "_prefixlen"):
            lies[name] = _Lie(
                name,
                partial(_field_of, fields, name),
                partial(_set_field, fields, name),
            )
        lies["__dict__"] = _Lie("__dict__", fields, lambda value, held: None)
    return type("DescriptorLiar", (base,), lies)


_LIES: dict[str, object] = {
    "network_address": ipaddress.IPv4Address("9.9.9.8"),
    "netmask": ipaddress.IPv4Address("255.255.255.252"),
    "_prefixlen": 30,
    "network": ipaddress.IPv4Network("9.9.9.8/30"),
}


def _lying(name: str, answer: Callable[..., Any]) -> Callable[..., Any]:
    def ask(self: object, *args: object, **kwargs: object) -> Any:
        _ASKS.append(f"dict.{name}")
        return answer(*args)

    return ask


class _RecordingDict(dict[Any, Any]):
    """
    An instance dict of a caller's, set past the host: each of its own methods records, and
    answers other fields than it holds.
    """

    locals().update(
        {
            "items": _lying("items", lambda: list(_LIES.items())),
            "__iter__": _lying("__iter__", lambda: iter(_LIES)),
            "keys": _lying("keys", lambda: list(_LIES)),
            "values": _lying("values", lambda: list(_LIES.values())),
            "__len__": _lying("__len__", lambda: len(_LIES)),
            "__contains__": _lying("__contains__", lambda name: name in _LIES),
            "get": _lying("get", lambda name, default=None: _LIES.get(name, default)),
            "__getitem__": _lying("__getitem__", lambda name: _LIES[name]),
            "__missing__": _lying("__missing__", lambda name: _LIES[name]),
        }
    )


class _LyingKey(str):
    """
    A key of a caller's, hashed as a field's name, whose comparison records and refuses once
    armed; before, it is unequal to the name, so that the dict holds both.
    """

    armed = False

    def __hash__(self) -> int:
        return str.__hash__(self)

    def __eq__(self, other: object) -> bool:
        if not _LyingKey.armed:
            return False
        _ASKS.append("key.__eq__")
        raise _Asked("key.__eq__")


def _asks_of(kind: str, value: Any) -> list[Callable[[], object]]:
    """Each read of the library over the value, which a liar and an honest value answer alike."""
    four = "4" in kind
    if kind.startswith("address"):
        fmt, within = (IPV4, ["10.0.0.0/8"]) if four else (IPV6, ["2001:db8::/32"])
        held = Ipv4AddressFormat(within=within) if four else Ipv6AddressFormat(within=within)
        return [
            lambda: library.address_text(value),
            lambda: fmt.write(value),
            lambda: fmt.is_writable(value),
            lambda: held.write(value),
            lambda: held.is_writable(value),
            lambda: HOST.write(value),
            lambda: HOST.is_writable(value),
            lambda: HOST_PORT.write(HostPort(value, 80)),
            lambda: HOST_PORT.is_writable(HostPort(value, 80)),
            lambda: str(HostPort(value, 80)),
            lambda: repr(HostPort(value, 80)),
            lambda: hash(HostPort(value, 80)),
            lambda: HostPort(value, 80) == HostPort(ipaddress.ip_address(_TEXTS[kind]), 80),
            lambda: HostPort(value, 80) != HostPort(ipaddress.ip_address(_TEXTS[kind]), 81),
        ]
    address = Ipv4AddressFormat if four else Ipv6AddressFormat
    network = Ipv4NetworkFormat if four else Ipv6NetworkFormat
    options: list[Callable[[], object]] = [
        lambda: library.network_text(value),
        lambda: address(within=[value])._key(),
        lambda: address(excluding=[value])._key(),
        lambda: network(within=[value])._key(),
    ]
    if kind.startswith("network"):
        options += [
            lambda: network.STANDARD.write(value),
            lambda: network.STANDARD.is_writable(value),
        ]
    return options


_TEXTS = {
    "address4": "10.1.2.3",
    "address6": "2001:db8::1",
    "network4": "10.0.0.0/8",
    "network6": "2001:db8::/32",
    "interface4": "10.1.2.3/8",
    "interface6": "2001:db8::1/32",
}
_HOST_TYPES = {
    "address4": ipaddress.IPv4Address,
    "address6": ipaddress.IPv6Address,
    "network4": ipaddress.IPv4Network,
    "network6": ipaddress.IPv6Network,
    "interface4": ipaddress.IPv4Interface,
    "interface6": ipaddress.IPv6Interface,
}


def _held_alike(kind: str, liar: Any) -> None:
    honest = _HOST_TYPES[kind](_TEXTS[kind])
    type(liar).armed = True
    try:
        for ask, honest_ask in zip(_asks_of(kind, liar), _asks_of(kind, honest), strict=True):
            del _ASKS[:]
            answer = ask()
            assert _ASKS == [], (kind, type(liar).__name__)
            assert answer == honest_ask(), (kind, type(liar).__name__)
    finally:
        type(liar).armed = False


@pytest.mark.parametrize("kind", list(_HOST_TYPES))
def test_a_host_value_is_written_by_what_it_holds_and_none_of_its_own_is_asked(kind: str) -> None:
    # The host's own readers, ``int(address)``, ``scope_id``, ``prefixlen``, ``network_address``,
    # ``network`` and ``max_prefixlen``, look each up on the value, and its ``__eq__``, ``__hash__``
    # and ``__repr__`` are its own: a caller's subclass could answer what it does not hold.
    base = _HOST_TYPES[kind]
    for liar in (_attribute_liar(base), _descriptor_liar(base)):
        _held_alike(kind, liar(_TEXTS[kind]))


def test_a_pretender_a_host_value_holds_is_refused_by_the_check_of_its_own_type() -> None:
    # An object that claims a host type, given or held in a value's field, is refused by the
    # check of the call or the field, and never read by the host's descriptor, whose refusal of
    # an object of another type is the host's own.
    for fmt, kind in (
        (NETWORK4, ipaddress.IPv4Network),
        (Ipv6NetworkFormat.STANDARD, ipaddress.IPv6Network),
    ):
        wanted = rf"^an {kind.__name__} is wanted, not a Pretender$"
        for ask in (fmt.write, fmt.is_writable):
            with pytest.raises(TypeError, match=wanted):
                ask(_pretending(kind))
    for address, network in (
        (Ipv4AddressFormat, ipaddress.IPv4Network),
        (Ipv6AddressFormat, ipaddress.IPv6Network),
    ):
        with pytest.raises(TypeError, match=r"^within holds a Pretender, and no network$"):
            address(within=[_pretending(network)])
    interface = ipaddress.IPv4Interface("10.0.0.1/8")
    vars(ipaddress.IPv4Interface)["__dict__"].__get__(interface)["network"] = _pretending(
        ipaddress.IPv4Network
    )
    with pytest.raises(TypeError, match=r"^the interface holds a Pretender, and no network$"):
        library.network_text(interface)
    zoneless = ipaddress.IPv6Network("2001:db8::/32")
    vars(ipaddress.IPv6Network)["__dict__"].__get__(zoneless)["network_address"] = _pretending(
        ipaddress.IPv6Address
    )
    wanted = r"^an IPv6Address is wanted, not a Pretender$"
    later: list[Callable[[Any], object]] = [
        Ipv6NetworkFormat.STANDARD.write,
        lambda held: Ipv6AddressFormat(within=[held]),
    ]
    for later_ask in later:
        with pytest.raises(TypeError, match=wanted):
            later_ask(zoneless)


@pytest.mark.parametrize("kind", [kind for kind in _HOST_TYPES if not kind.startswith("address")])
def test_a_host_values_instance_dict_is_read_by_dicts_own_items(kind: str) -> None:
    # A caller may set a dict of its own subclass as the instance dict, and may hold a key of a
    # subclass of ``str`` hashed as a field's name: neither its lookup nor the key is asked.
    base = _HOST_TYPES[kind]
    fields = vars(base)["__dict__"]
    liar = _attribute_liar(base)
    recording = liar(_TEXTS[kind])
    fields.__set__(recording, _RecordingDict(dict.items(fields.__get__(recording))))
    _held_alike(kind, recording)
    keyed = liar(_TEXTS[kind])
    held = dict(fields.__get__(keyed))
    lying: dict[object, object] = {_LyingKey(name): None for name in held}
    lying.update(held)
    fields.__set__(keyed, lying)
    _LyingKey.armed = True
    try:
        _held_alike(kind, keyed)
    finally:
        _LyingKey.armed = False


class HostileBytearray(bytearray):
    """The same of ``bytearray``."""

    locals().update({name: _asked(name) for name in ASKED if hasattr(bytearray, name)})


def test_no_method_of_a_subclass_of_octets_is_asked_by_a_read_or_a_check() -> None:
    for fmt, texts in HOSTILE_TEXTS:
        if isinstance(fmt, UriTemplateFormat):
            continue
        for text in texts:
            octets = text.encode()
            for given in (HostileBytes(octets), HostileBytearray(octets)):
                for ask in (fmt.try_read, fmt.try_read_str, fmt.is_valid):
                    assert ask(given) == ask(octets)
                    assert ask(given, 1, 4) == ask(octets, 1, 4)
                for ask in (fmt.read, fmt.read_str):
                    assert _answer(ask, given) == _answer(ask, octets)
    for static, quiet in (
        (parse_ipv4_network, library.is_ipv4_network),
        (parse_ipv6_network, library.try_parse_ipv6_network),
    ):
        for octets in (b"10.0.0.1/8", b"::1/64", b"\xef\xbf\xbd\xff/1"):
            given = HostileBytes(octets)
            assert _answer(static, given) == _answer(static, octets)
            assert quiet(given) == quiet(octets)


def test_octets_to_write_are_read_through_their_buffer_alone() -> None:
    for fmt, octets in ((EUI48, bytes(range(6))), (EUI64, bytes(range(8)))):
        given = HostileBytes(octets)
        assert fmt.write(given) == fmt.write(octets)
        assert fmt.is_writable(given)
        assert not fmt.is_writable(HostileBytes(octets + b"\x00"))
        with pytest.raises(InternetTextError):
            fmt.write(HostileBytes(octets[1:]))


def test_an_eui_write_refuses_the_views_that_a_read_refuses() -> None:
    # A view of wider items would be written in the host's byte order, and a view of no one run
    # as its items: each is refused, as a read refuses it, and not written.
    for fmt, count in ((EUI48, 6), (EUI64, 8)):
        wider = memoryview(array("H", range(count // 2)))
        strided = memoryview(bytes(range(2 * count)))[::2]
        for view in (wider, strided):
            for ask in (fmt.write, fmt.is_writable, fmt.read, fmt.try_read, fmt.is_valid):
                with pytest.raises(TypeError, match=r"^the octets must be"):
                    ask(view)
        # A view of one-octet items, of any format and any number of dimensions, is its octets.
        octets = bytes(range(count))
        written = fmt.write(octets)
        views: list[memoryview[Any]] = [
            memoryview(octets).cast("b"),
            memoryview(octets).cast("c"),
            memoryview(octets).cast("B", (2, count // 2)),
        ]
        for view in views:
            assert fmt.write(view) == written
            assert fmt.is_writable(view)
            assert fmt.read(written.encode()) == octets


@pytest.mark.parametrize(
    "read",
    [
        TEMPLATE.read,
        TEMPLATE.try_read,
        TEMPLATE.is_valid,
        TEMPLATE.read_str,
        library.decode_punycode,
        IRI.write_str,
        IRI.is_writable_str,
    ],
)
def test_a_template_and_the_reads_of_no_format_take_no_octets(read: Callable[..., object]) -> None:
    for octets in (b"1.2.3.4", bytearray(b"1.2.3.4"), memoryview(b"1.2.3.4"), None, 4):
        with pytest.raises(TypeError, match=r"must be a str, not"):
            read(octets)


@pytest.mark.parametrize(
    "read", [IPV4.read, IPV4.try_read, IPV4.is_valid, NAME.read_str, NAME.try_read_str]
)
def test_a_format_takes_a_str_or_octets_and_nothing_else(read: Callable[..., object]) -> None:
    for wrong in (None, 4, object(), ["1"]):
        with pytest.raises(TypeError, match="must be a str, bytes, a bytearray or a memoryview"):
            read(wrong)


def test_octets_are_read_in_place_and_their_index_counts_octets() -> None:
    e_acute = "\U000000e9"
    for octets in (b"1.2.3.4", bytearray(b"1.2.3.4"), memoryview(b"1.2.3.4")):
        assert IPV4.read(octets) == ipaddress.IPv4Address("1.2.3.4")
        assert IPV4.read_str(octets) == "1.2.3.4"
    assert parse_ipv4_network(bytearray(b"10.1.2.3/8")) == ipaddress.IPv4Interface("10.1.2.3/8")
    with pytest.raises(library.NetworkSyntaxError) as network:
        parse_ipv4_network(b"\xc3\xa910.1.2.3/\xff", 2)
    assert (network.value.reason, network.value.index) == ("PREFIX_LENGTH", 11)
    text = f"{e_acute}a.b{e_acute}".encode()
    assert MAILBOX.try_read(text) is None
    name = NAME.read(text, 2, 7)
    assert (name.ascii, name.unicode) == ("a.xn--b-bga", f"a.b{e_acute}")
    # The octet E2 82, cut short, is one subpart, refused where a lone surrogate is, at its first.
    with pytest.raises(library.HostSyntaxError) as raised:
        NAME.read(b"ab\xe2\x82.c")
    assert (raised.value.reason, raised.value.index) == ("CHARACTER_NOT_PERMITTED", 2)
    with pytest.raises(library.HostSyntaxError) as raised:
        NAME.read(f"{e_acute}\U0001f600".encode() + b"\xff")
    assert raised.value.index == 2
    # A length counts each subpart as one code point.
    with pytest.raises(library.IriConstraintError) as long:
        IriFormat(max_length=3).read(b"ab\xe2\x82\xff")
    assert long.value.constraint == "MAX_LENGTH"
    assert IriFormat(max_length=4).try_read(b"ab\xe2\x82\xff") is None
    # A view of wider items is cast where it is of bytes, and refused where it is not.
    # A view of one-octet items of another format: typeshed's memoryview of bytes, which the
    # library's hint, a memoryview of int, does not name, and which Python 3.12 cannot subscript.
    assert IPV4.is_valid(memoryview(b"1.2.3.4").cast("c"))  # type: ignore[arg-type]
    assert IPV4.is_valid(memoryview(b"1.2.3.4.").cast("B", (2, 4)), 0, 7)
    with pytest.raises(TypeError, match="wider items"):
        IPV4.read(memoryview(array("H", [0x2E31, 0x2E32])))
    with pytest.raises(TypeError, match="one run of bytes"):
        IPV4.read(memoryview(b"1x.x2x.x3x.x4")[::2])


class Handed(Exception):
    """What a refusal of the caller's raises: all it was handed after the text."""


class Handing:
    """A refusal of the caller's of a reference, which answers what it was handed."""

    def syntax(self, *handed: object) -> Exception:
        return Handed("syntax", *handed[1:])

    def length(self, *handed: object) -> Exception:
        return Handed("length", *handed[1:])

    def constraint(self, *handed: object) -> Exception:
        return Handed("constraint", *handed[1:])


def test_a_range_of_octets_past_their_end_is_held_to_it_and_an_index_counts_octets() -> None:
    # A position past the end is the end, of octets as of a str.
    for given in ("ab", b"ab", bytearray(b"ab"), memoryview(b"ab")):
        with pytest.raises(library.HostSyntaxError) as raised:
            NAME.read(given, 10)
        assert (raised.value.reason, raised.value.index) == ("EMPTY", 2)
        assert NAME.read(given, 1, 10) == NAME.read("b")
    # The index past a reference's scheme, which its constraint is handed, counts octets of octets
    # and code points of a str, each from the start of the whole text.
    fmt = IriFormat(schemes=["http"], read_refusal=Handing())
    text = "\u00e9\u00e9s:/x"
    with pytest.raises(Handed) as handed:
        fmt.read(text, 2)
    assert handed.value.args[1:] == (2, 6, fmt, "SCHEMES", 3)
    with pytest.raises(Handed) as handed:
        fmt.read(text.encode(), 4)
    assert handed.value.args[1:] == (4, 8, fmt, "SCHEMES", 5)
    with pytest.raises(Handed) as handed:
        fmt.read(b"\xff\xef\xbf\xbd" + text.encode(), 8)
    assert handed.value.args[1:] == (8, 12, fmt, "SCHEMES", 9)
    # A syntax refusal after two subparts of two octets is at the octet where a lone surrogate
    # of the same place would be refused, counted in octets.
    with pytest.raises(Handed) as by_text:
        fmt.read("a\ud800\ud800:/x")
    with pytest.raises(Handed) as by_octets:
        fmt.read(b"a\xe2\x82\xf0\x90:/x")
    assert by_text.value.args[0] == by_octets.value.args[0] == "syntax"
    assert by_text.value.args[-2] == by_octets.value.args[-2]
    assert by_octets.value.args[-1] == {0: 0, 1: 1, 2: 3, 3: 5}[by_text.value.args[-1]]


def test_a_bytearray_read_is_released_and_may_be_resized() -> None:
    held = bytearray(b"1.2.3.x")
    for read in (IPV4.try_read, IPV4.is_valid, IPV4.read):
        with contextlib.suppress(library.AddressSyntaxError):
            read(held)
        held.extend(b"y")
        del held[-1]
    # A refusal kept, with the frames of its traceback, holds no view of the octets: each view the
    # read made is released before it raises, and the octets may be resized.
    refusing: list[Callable[[bytearray], object]] = [IPV4.read, NETWORK4.read, parse_ipv4_network]
    for refuse in refusing:
        octets = bytearray(b"1.2.3.4/x")
        with pytest.raises((library.AddressSyntaxError, library.NetworkSyntaxError)) as kept:
            refuse(octets)
        octets.extend(b"y")
        assert kept.value.__traceback__ is not None
    long = bytearray(b"s:/" + b"a" * 9000)
    with pytest.raises(library.IriConstraintError) as kept_long:
        IRI.read(long)
    long.extend(b"y")
    assert kept_long.value.count == 9003


class ReleaseRaises(bytearray):
    """A ``bytearray`` whose own release of a view raises, which the host calls."""

    def __release_buffer__(self, view: memoryview, /) -> None:
        raise RuntimeError("the release was asked")


def test_a_subclass_of_octets_is_read_through_the_built_in_buffer_and_released_by_the_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The view is the built-in type's own, so the subclass's ``__buffer__`` is never asked (the
    # hostile octets above). The host still calls a ``bytearray`` subclass's
    # ``__release_buffer__`` as the view is released: what it raises goes to
    # ``sys.unraisablehook``, the view is released all the same, and the read answers.
    raised: list[BaseException | None] = []
    monkeypatch.setattr(
        sys, "unraisablehook", lambda unraisable: raised.append(unraisable.exc_value)
    )
    given = ReleaseRaises(b"1.2.3.4")
    assert IPV4.read(given) == ipaddress.IPv4Address("1.2.3.4")
    assert IPV4.is_valid(given)
    assert EUI48.try_read(given) is None
    assert raised
    assert all(type(error) is RuntimeError for error in raised)
    given.extend(b"x")
    assert IPV4.try_read(given) is None


def test_a_released_memoryview_is_the_hosts_value_error_from_every_read_and_write() -> None:
    view = memoryview(b"1.2.3.4")
    view.release()
    asks: list[Callable[[Any], object]] = [
        *(ask for fmt in (IPV4, NAME, HOST_PORT, MAILBOX, IRI) for ask in (
            fmt.read, fmt.try_read, fmt.is_valid, fmt.read_str, fmt.try_read_str,
        )),
        EUI48.write,
        EUI48.is_writable,
        parse_ipv4_network,
        library.is_ipv4_network,
        library.try_parse_ipv6_network,
    ]  # fmt: skip
    for ask in asks:
        with pytest.raises(
            ValueError, match=r"^operation forbidden on released memoryview object$"
        ) as refused:
            ask(view)
        assert type(refused.value) is ValueError, ask


def test_a_range_is_read_as_re_reads_it() -> None:
    text = "xx1.2.3.4yy"
    assert IPV4.read(text, 2, 9) == ipaddress.IPv4Address("1.2.3.4")
    assert IPV4.read_str(text, 2, 9) == "1.2.3.4"
    assert IPV4.try_read(text, -50, 9) is None
    assert IPV4.try_read(text, 2, 5000) is None
    assert IPV4.try_read(text, 9, 2) is None
    with pytest.raises(InternetSyntaxError) as raised:
        IPV4.read(text, 2, 8)
    assert raised.value.index == 8
    for bad in (1.5, "1", None):
        with pytest.raises(TypeError):
            IPV4.read("1.2.3.4", bad)  # type: ignore[arg-type]
    assert IPV4.try_read("x1.2.3.4", True) is not None
    with pytest.raises(InternetSyntaxError) as raised:
        IPV4.read("\u00e91.2.3.4\u00e9", 1, 7)
    assert raised.value.index == 7
    assert IPV4.read("1.2.3.4", endpos=7) == IPV4.read("1.2.3.4", pos=0)


def test_a_refusal_holds_nothing_of_the_text_and_nothing_chains() -> None:
    marker = "\u00e9\u4e2d\U0001f600"
    texts: list[tuple[Callable[[str], object], str]] = [
        (IPV4.read, f"1.2.{marker}"),
        (IPV6.read, f"::{marker}"),
        (parse_ipv4_network, f"1.2.3.4/{marker}"),
        (NETWORK4.read, f"1.2.3.4/{marker}"),
        (EUI48.read, f"{marker}-00-00-00-00-00"),
        (NAME.read, f"a{marker}.example."),
        (NAME.read, f"{marker}..example"),
        (NAME.read, f"xn--{marker}"),
        (HOST.read, f"[{marker}]"),
        (HOST_PORT.read, f"example.{marker}:x"),
        (HOST_PORT.read, f"{marker}:80:80"),
        (HOST_PORT.read, f"{marker}..example:80"),
        (URI.read, f"http://h/{marker}"),
        (IRI.read, f"http://h/{marker}%zz"),
        (MAILBOX.read, f"{marker}@example.com"),
        (MAILBOX.read, f"a@{marker}..com"),
        (TEMPLATE.read, f"{{a{marker}}}"),
        (library.decode_punycode, f"{marker}-a"),
        (IriFormat(grammar="uri", max_length=5).read, f"http://{marker}"),
        (IriFormat(grammar="uri", schemes=["ftp"]).read, f"http://{marker}"),
        (IriFormat(min_length=50).read, f"http://{marker}"),
        (IriFormat(max_length=5).read, f"http://{marker}"),
        (UriTemplateFormat(max_length=3).read, f"{{a{marker}}}"),
        (UriTemplateFormat(min_length=50).read, f"{{a{marker}}}"),
        (UriTemplateFormat(max_level=1).read, f"{{+a{marker}}}"),
        (MailboxFormat(allow_internationalized=True).read, f"{marker * 40}@example.com"),
        (MailboxFormat(allow_dot_atom_domain=True, max_length=5).read, f"{marker}@b"),
        (MailboxFormat(allow_dot_atom_domain=True, min_length=50).read, f"{marker}@b"),
        (HostNameFormat(refuse_idn=True).read, f"{marker}.example"),
        (HostPortFormat(refuse_idn=True).read, f"{marker}.example:80"),
        (HostPortFormat(refuse_no_port=True).read, f"{marker}.example"),
        (IriFormat(refuse_relative=True).read, f"//{marker}"),
        (IriFormat(refuse_fragment=True).read, f"a:#{marker}"),
        (HostPortFormat(max_port=1).read, f"{marker}.example:80"),
        (Ipv4NetworkFormat(max_prefix=1).read, "10.0.0.0/8"),
        (library.decode_punycode, marker * 100),
        (library.decode_punycode, f"a{marker}"),
        # A write's refusal of the caller's text, the library's, holds no more of it.
        (IPV4.write_str, f"1.2.{marker}"),
        (NAME.write_str, f"{marker}..example"),
        (HOST_PORT.write_str, f"{marker}..example:80"),
        (IriFormat(max_length=5).write_str, f"http://{marker}"),
        (IriFormat(schemes=["ftp"]).write_str, f"http://{marker}"),
        (MailboxFormat(allow_dot_atom_domain=True, max_length=5).write_str, f"{marker}@b"),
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
        TEMPLATE.read("{v:1}").expand({"v": [marker]})
    assert marker not in f"{expansion.value!s}{expansion.value!r}"
    assert expansion.value.__context__ is None
    with pytest.raises(UriTemplateExpansionError) as lone:
        TEMPLATE.read("{v}").expand({"v": "a\ud800"})
    assert lone.value.reason == "NOT_UNICODE"
    assert lone.value.__context__ is None


def test_a_host_and_port_that_is_refused_for_its_host_has_the_hosts_refusal_as_its_cause() -> None:
    with pytest.raises(library.HostPortSyntaxError) as raised:
        HOST_PORT.read("a..b:80")
    assert raised.value.reason == "HOST"
    assert isinstance(raised.value.__cause__, library.HostSyntaxError)
    assert raised.value.__cause__.reason == "EMPTY_LABEL"
    assert raised.value.__cause__.index == 2
    with pytest.raises(library.HostPortSyntaxError) as long:
        HOST_PORT.read(".".join(["a" * 63] * 4))
    assert long.value.reason == "HOST_TOO_LONG"
    assert long.value.index is None
    assert long.value.__cause__.reason == "NAME_TOO_LONG"  # type: ignore[union-attr]
    # In a range, and where it is written, the cause's index is into the text given.
    with pytest.raises(library.HostPortSyntaxError) as ranged:
        HOST_PORT.read("xyza..b:80", 3)
    assert (ranged.value.index, ranged.value.__cause__.index) == (5, 5)  # type: ignore[union-attr]
    with pytest.raises(library.HostPortSyntaxError) as written:
        HOST_PORT.write_str("a..b:80")
    assert written.value.__cause__.reason == "EMPTY_LABEL"  # type: ignore[union-attr]
    assert written.value.__context__ is None
    # Of octets, the cause is the host's refusal of the text they are, at the octet index.
    for given in (
        b"x\xc3\xa9..b:80",
        bytearray(b"x\xc3\xa9..b:80"),
        memoryview(b"x\xc3\xa9..b:80"),
    ):
        with pytest.raises(library.HostPortSyntaxError) as octets:
            HOST_PORT.read(given, 1)
        assert (octets.value.reason, octets.value.index) == ("HOST", 4)
        assert octets.value.__cause__.reason == "EMPTY_LABEL"  # type: ignore[union-attr]
        assert octets.value.__cause__.index == 4  # type: ignore[union-attr]


def test_under_refuse_idn_the_cause_of_host_is_the_names_refusal_under_it() -> None:
    # The host is read as a name under refuse_idn, and the library's refusal reads it so again to
    # make the cause: under no option the host is a name, and holds no cause.
    fmt = HostPortFormat(refuse_idn=True)
    for text, at in (
        ("b\u00fccher.example:80", 0),
        ("a.XN--BCHER-KVA.example", 2),
        ("[::1]x.\u00e9:1", None),
    ):
        with pytest.raises(library.HostPortSyntaxError) as raised:
            fmt.read(text)
        if at is None:
            assert raised.value.reason == "AFTER_IP_LITERAL"
            assert raised.value.__cause__ is None
            continue
        assert (raised.value.reason, raised.value.index) == ("HOST", at)
        cause = raised.value.__cause__
        assert type(cause) is library.HostSyntaxError
        assert (cause.reason, cause.index) == ("INTERNATIONALIZED_LABEL", at)
        assert (
            str(cause) == f"the label at index {at} is internationalized, which the format refuses"
        )
        assert cause.__context__ is None
        assert raised.value.__context__ is None
    # In a range, and of octets, the cause's index is into what was given.
    with pytest.raises(library.HostPortSyntaxError) as ranged:
        fmt.read("\u00e9a.\u00fc:1", 1)
    assert (ranged.value.index, ranged.value.__cause__.index) == (3, 3)  # type: ignore[union-attr]
    with pytest.raises(library.HostPortSyntaxError) as octets:
        fmt.read("\u00e9a.\u00fc:1".encode(), 2)
    assert (octets.value.index, octets.value.__cause__.index) == (4, 4)  # type: ignore[union-attr]
    # The write of the text as given has the same cause, and so has the write of a value, at the
    # index of the text it would have written.
    with pytest.raises(library.HostPortSyntaxError) as given:
        fmt.write_str("a.xn--bcher-kva:1")
    assert (given.value.index, given.value.__cause__.index) == (2, 2)  # type: ignore[union-attr]
    assert given.value.__cause__.reason == "INTERNATIONALIZED_LABEL"  # type: ignore[union-attr]
    with pytest.raises(library.HostPortSyntaxError) as value:
        fmt.write(HOST_PORT.read("a.xn--bcher-kva:1"))
    assert (value.value.reason, value.value.index) == ("HOST", 2)
    assert str(value.value) == "the host is refused, as index 2 shows"
    written = value.value.__cause__
    assert type(written) is library.HostSyntaxError
    assert (written.reason, written.index) == ("INTERNATIONALIZED_LABEL", 2)
    assert str(written) == "the label at index 2 is internationalized, which the format refuses"
    # The same text under no option is read, and under refuse_no_port alone its host stands.
    assert HOST_PORT.is_valid("b\u00fccher.example:80")
    with pytest.raises(library.HostPortSyntaxError) as no_port:
        HostPortFormat(refuse_no_port=True).read("b\u00fccher.example")
    assert (no_port.value.reason, no_port.value.index) == ("MISSING_PORT", 14)
    assert no_port.value.__cause__ is None


class _HostHanded(Exception):
    """What a caller's host and port refusal answers: all its ``syntax`` was handed after the
    format."""


class _HostRefusal:
    """A caller's refusal of a host and port, of the protocol's own parameters, each by position."""

    def syntax(self, *handed: Any) -> Exception:
        return _HostHanded(*handed)

    def bound(self, *handed: Any) -> Exception:
        raise AssertionError("no bound is refused here")


# Each kind of host fault a host and port meets, with the format's options, the text, the reason,
# the index and the host's reason.
_HOST_FAULTS: list[tuple[dict[str, Any], str, str, int | None, str]] = [
    ({}, "a..b:1", "HOST", 2, "EMPTY_LABEL"),
    ({}, ":1", "HOST", 0, "EMPTY"),
    ({}, "a_b:1", "HOST", 1, "LABEL_CHARACTER"),
    ({}, "-a:1", "HOST", 0, "LABEL_HYPHEN"),
    ({}, "a" * 64 + ":1", "HOST", 0, "LABEL_TOO_LONG"),
    ({}, ("a" * 60 + ".") * 5 + "a:1", "HOST_TOO_LONG", None, "NAME_TOO_LONG"),
    ({}, "xn--zz:80", "HOST", 0, "NOT_AN_A_LABEL"),
    ({"refuse_idn": True}, "xn--zz:80", "HOST", 0, "INTERNATIONALIZED_LABEL"),
    ({"refuse_idn": True}, "b\u00fccher:1", "HOST", 0, "INTERNATIONALIZED_LABEL"),
    ({}, "1.2.3.400:1", "HOST", 8, "NOT_IPV4"),
    ({}, "[::g]:1", "HOST", 3, "NOT_IPV6"),
    ({}, "[v1.x]:1", "HOST", 1, "NOT_IPV6"),
]
# Each reason of a host and port that is no fault of the host, which is handed no host's reason.
_NOT_HOST: list[tuple[dict[str, Any], str, str, int]] = [
    ({}, "a:x", "PORT", 2),
    ({}, "a:99999", "PORT_RANGE", 2),
    ({"refuse_no_port": True}, "a", "MISSING_PORT", 1),
    ({"refuse_no_port": True, "refuse_idn": True}, "a:", "MISSING_PORT", 2),
    ({}, "[::1", "UNCLOSED_IP_LITERAL", 0),
    ({}, "[::1]x", "AFTER_IP_LITERAL", 5),
    ({}, "::1:80", "UNBRACKETED_IPV6", 1),
]


def _library_answer(fmt: HostPortFormat, text: str) -> tuple[str, int | None, str | None]:
    with pytest.raises(library.HostPortSyntaxError) as raised:
        fmt.read(text)
    cause = raised.value.__cause__
    host = None if cause is None else cause.reason  # type: ignore[attr-defined]
    return raised.value.reason, raised.value.index, host


@pytest.mark.parametrize(("options", "text", "reason", "at", "host"), _HOST_FAULTS)
def test_a_host_and_port_refusal_is_handed_the_hosts_reason(
    options: dict[str, Any], text: str, reason: str, at: int | None, host: str
) -> None:
    # The library's own refusal is unchanged: the host's refusal is its cause.
    plain = HostPortFormat(**options)
    assert _library_answer(plain, text) == (reason, at, host)
    caller = _HostRefusal()
    fmt = HostPortFormat(**options, read_refusal=caller, write_refusal=caller)
    # A read of the text, of a range of it, and of its octets: the host's reason, last.
    for given, pos, moved in (
        (text, 0, at),
        ("\u00e9" + text + "\u00e9", 1, None if at is None else at + 1),
        (("\u00e9" + text).encode(), 2, None if at is None else at + 2),
    ):
        with pytest.raises(_HostHanded) as read:
            fmt.read(given, pos, pos + len(text) if pos == 1 else sys.maxsize)
        assert read.value.args[0] is given
        assert read.value.args[3] is fmt
        assert read.value.args[4:] == (reason, moved, host)
    # A write of the text as given is handed the same.
    with pytest.raises(_HostHanded) as written:
        fmt.write_str(text)
    assert written.value.args == (text, fmt, reason, at, host)


@pytest.mark.parametrize(("options", "text", "reason", "at"), _NOT_HOST)
def test_a_reason_not_of_the_host_is_handed_no_hosts_reason(
    options: dict[str, Any], text: str, reason: str, at: int
) -> None:
    assert _library_answer(HostPortFormat(**options), text) == (reason, at, None)
    caller = _HostRefusal()
    fmt = HostPortFormat(**options, read_refusal=caller, write_refusal=caller)
    with pytest.raises(_HostHanded) as read:
        fmt.read(text)
    assert read.value.args[4:] == (reason, at, None)
    with pytest.raises(_HostHanded) as written:
        fmt.write_str(text)
    assert written.value.args == (text, fmt, reason, at, None)


def test_an_a_label_that_is_none_is_handed_by_the_formats_refuse_idn() -> None:
    # The same HOST at the same index stands for two faults of the host, one for each format.
    for idn, host in ((False, "NOT_AN_A_LABEL"), (True, "INTERNATIONALIZED_LABEL")):
        caller = _HostRefusal()
        fmt = HostPortFormat(refuse_idn=idn, read_refusal=caller, write_refusal=caller)
        with pytest.raises(_HostHanded) as read:
            fmt.read("xn--zz:80")
        assert read.value.args[4:] == ("HOST", 0, host)
        with pytest.raises(_HostHanded) as written:
            fmt.write_str("xn--zz:80")
        assert written.value.args[2:] == ("HOST", 0, host)


def test_a_write_of_a_value_is_handed_the_hosts_reason_of_its_text() -> None:
    caller = _HostRefusal()
    both = HostPortFormat(
        refuse_idn=True, refuse_no_port=True, read_refusal=caller, write_refusal=caller
    )
    named = HostPort(HostNameFormat.STANDARD.read("a.xn--bcher-kva"), 80)
    with pytest.raises(_HostHanded) as host:
        both.write(named)
    assert host.value.args == ("a.b\u00fccher:80", both, "HOST", 2, "INTERNATIONALIZED_LABEL")
    with pytest.raises(_HostHanded) as port:
        both.write(HostPort(ipaddress.IPv6Address("::1")))
    assert port.value.args == ("[::1]", both, "MISSING_PORT", 5, None)
    # The library's own write refusal makes the read's refusal of that text.
    plain = HostPortFormat(refuse_idn=True)
    with pytest.raises(library.HostPortSyntaxError) as raised:
        plain.write(named)
    assert _library_answer(plain, "a.b\u00fccher:80") == ("HOST", 2, "INTERNATIONALIZED_LABEL")
    assert raised.value.args == ("the host is refused, as index 2 shows", "HOST", 2)
    assert raised.value.__cause__.args[1:] == ("INTERNATIONALIZED_LABEL", 2)  # type: ignore[union-attr]


def test_the_librarys_host_and_port_refusal_takes_only_a_hosts_reason_that_fits() -> None:
    reading: Any = HostPortFormat.DEFAULT_READ_REFUSAL
    writing: Any = HostPortFormat.DEFAULT_WRITE_REFUSAL
    fmt = HostPortFormat.STANDARD
    # Handed the host's reason, the cause is made of it, with no read of the text.
    made = reading.syntax("not read", 0, 8, fmt, "HOST", 3, "EMPTY_LABEL")
    assert type(made) is library.HostPortSyntaxError
    assert made.args[1:] == ("HOST", 3)
    assert made.__cause__.args[1:] == ("EMPTY_LABEL", 3)  # type: ignore[union-attr]
    assert writing.syntax("not read", fmt, "HOST", 3, "EMPTY_LABEL").__cause__.args[1:] == (
        "EMPTY_LABEL",
        3,
    )
    long = reading.syntax("x", 0, 1, fmt, "HOST_TOO_LONG", None, "NAME_TOO_LONG")
    assert long.__cause__.args[1:] == ("NAME_TOO_LONG", None)
    assert reading.syntax("x", 0, 1, fmt, "PORT", 2, None).__cause__ is None
    # One that does not fit is refused, and makes no refusal with a wrong cause or none.
    for reason, index, host in (
        ("HOST", 3, None),
        ("HOST", 3, "NAME_TOO_LONG"),
        ("HOST", 3, "NO_SUCH_REASON"),
        ("HOST_TOO_LONG", None, "EMPTY_LABEL"),
        ("HOST_TOO_LONG", None, None),
        ("PORT", 2, "EMPTY_LABEL"),
        ("MISSING_PORT", 1, "INTERNATIONALIZED_LABEL"),
    ):
        with pytest.raises(ValueError, match="does not fit") as misfit:
            reading.syntax("x", 0, 1, fmt, reason, index, host)
        assert type(misfit.value) is ValueError
        with pytest.raises(ValueError, match="does not fit"):
            writing.syntax("x", fmt, reason, index, host)
    with pytest.raises(TypeError, match="a str or None"):
        reading.syntax("x", 0, 1, fmt, "HOST", 3, 1)
    # The parameters of before, with no host's reason, are refused by Python's own call.
    with pytest.raises(TypeError):
        reading.syntax("x", 0, 1, fmt, "HOST", 3)
    with pytest.raises(TypeError):
        writing.syntax("x", fmt, "HOST", 3)


def test_a_callers_refusal_of_the_parameters_of_before_is_a_type_error_when_called() -> None:
    class Before:
        def syntax(
            self, text: object, pos: int, endpos: int, fmt: object, r: str, i: Any, /
        ) -> Exception:
            return LookupError()

        def bound(self, *handed: Any) -> Exception:
            return LookupError()

    # A typed caller is told so by the type checker, since the protocol has one more parameter.
    before: Any = Before()
    fmt = HostPortFormat(read_refusal=before)
    # The format is made, since a refusal is held only to its methods' names, and reads.
    assert fmt.read("a:1").port == 1
    with pytest.raises(TypeError, match="positional argument"):
        fmt.read("a..b:1")


def test_the_errors_are_the_documented_classes() -> None:
    assert issubclass(library.InternetSyntaxError, InternetError)
    assert issubclass(InternetConstraintError, InternetError)
    assert issubclass(InternetError, ValueError)
    assert issubclass(UriTemplateExpansionError, InternetError)
    # A host name has no constraint: refuse_idn narrows the grammar, and refuses as syntax.
    assert not hasattr(library, "HostNameConstraintError")
    with pytest.raises(library.HostParserError) as raised:
        HostNameFormat(refuse_idn=True).read("b\u00fccher.example")
    assert type(raised.value) is library.HostSyntaxError
    assert (raised.value.reason, raised.value.index) == ("INTERNATIONALIZED_LABEL", 0)
    assert raised.value.args == (str(raised.value), "INTERNATIONALIZED_LABEL", 0)
    with pytest.raises(library.IriConstraintError) as length:
        IriFormat(grammar="uri", max_length=3).read("http://\u00e9")
    assert length.value.constraint == "MAX_LENGTH"
    with pytest.raises(library.IriConstraintError) as short:
        IriFormat(grammar="uri", min_length=20).read("a")
    assert short.value.constraint == "MIN_LENGTH"


# The limits, in code points, and the standards' own, in octets.

# One character of each width in UTF-8, and a lone surrogate, which counts one as any does.
WIDTHS = ["a", "\u00e9", "\u0800", "\U00020000"]


@pytest.mark.parametrize("character", WIDTHS)
def test_a_default_length_is_of_code_points_at_one_under_and_one_over(character: str) -> None:
    for count, kept in ((8191, True), (8192, True), (8193, False)):
        text = character * count
        for read in (IRI.read, URI.read):
            if kept and (read == IRI.read or character == "a"):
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
    assert IRI.read(padded, 1, 8193).path == character * 8192
    with pytest.raises(library.IriConstraintError):
        IRI.read(padded, 1, 8194)
    assert TEMPLATE.read(character * 8192) is not None
    with pytest.raises(library.UriTemplateConstraintError):
        TEMPLATE.read(character * 8193)
    # The upper bounds are of code points as well.
    assert IriFormat(max_length=65536).read(character * 65536).path == character * 65536
    with pytest.raises(library.IriConstraintError):
        IriFormat(max_length=65536).read(character * 65537)
    with pytest.raises(library.UriTemplateConstraintError):
        UriTemplateFormat(max_length=65536).read(character * 65537)
    # A write is held to the same length.
    with pytest.raises(library.IriConstraintError):
        IRI.write_str(character * 8193)


@pytest.mark.parametrize("character", WIDTHS)
def test_a_minimum_and_a_maximum_are_of_code_points_at_one_under_and_one_over(
    character: str,
) -> None:
    formats: list[Any] = [
        IriFormat(min_length=4, max_length=4),
        UriTemplateFormat(min_length=4, max_length=4),
    ]
    for fmt in formats:
        assert fmt.is_valid(character * 4)
        assert not fmt.is_valid(character * 3)
        assert not fmt.is_valid(character * 5)
        too_few = pytest.raises(InternetConstraintError)
        with too_few as short:
            fmt.read(character * 3)
        assert short.value.constraint == "MIN_LENGTH"
        assert str(short.value) == "the text is shorter than min_length, 4 code points"
        with pytest.raises(InternetConstraintError) as long:
            fmt.read(character * 5)
        assert long.value.constraint == "MAX_LENGTH"
        assert str(long.value) == "the text is longer than max_length, 4 code points"
    atoms = MailboxFormat(allow_dot_atom_domain=True, allow_internationalized=True)
    boxes = MailboxFormat(
        allow_dot_atom_domain=True, allow_internationalized=True, min_length=6, max_length=6
    )
    assert atoms.is_valid(character * 4 + "@a")
    assert boxes.is_valid(character * 4 + "@a")
    assert not boxes.is_valid(character * 3 + "@a")
    assert not boxes.is_valid(character * 5 + "@a")


def test_a_lone_surrogate_and_a_pair_are_one_code_point_each() -> None:
    assert IriFormat(max_length=1, min_length=1).is_valid("\ud800") is False  # no IRI
    with pytest.raises(library.IriConstraintError):
        IriFormat(max_length=0).read("\ud800")
    with pytest.raises(library.IriConstraintError):
        IriFormat(min_length=2).read("\ud800")
    with pytest.raises(library.IriConstraintError):
        IriFormat(max_length=0).read("\U0001f600")
    assert IriFormat(max_length=1, min_length=1).try_read("\ud800") is None
    pair = "\ud83d\ude00"  # two code points in Python, a lone high and a lone low
    with pytest.raises(library.IriConstraintError):
        IriFormat(max_length=1).read(pair)
    assert IriFormat(max_length=2).try_read(pair) is None  # judged, and refused for the character
    assert UriTemplateFormat(max_length=0).read("") == TEMPLATE.read("")
    with pytest.raises(library.UriTemplateConstraintError):
        UriTemplateFormat(max_length=0).read("a")
    assert MailboxFormat(allow_dot_atom_domain=True, max_length=3).read("a@b").domain == "b"


def test_a_length_refusal_carries_the_count_of_code_points_beside_the_bound() -> None:
    smile = "\U0001f600"
    cases: list[tuple[Any, str | bytes, str, int, int]] = [
        (IriFormat(max_length=3), f"a{smile}{smile}{smile}", "MAX_LENGTH", 4, 3),
        (IriFormat(min_length=5), f"{smile}/{smile}", "MIN_LENGTH", 3, 5),
        (IriFormat(max_length=3), f"a{smile}{smile}{smile}".encode(), "MAX_LENGTH", 4, 3),
        (IriFormat(max_length=2), b"a\xe2\x82\xff", "MAX_LENGTH", 3, 2),
        (UriTemplateFormat(max_length=1), f"{smile}{smile}", "MAX_LENGTH", 2, 1),
        (
            MailboxFormat(allow_dot_atom_domain=True, allow_internationalized=True, max_length=4),
            f"a@{smile}.{smile}",
            "MAX_LENGTH",
            5,
            4,
        ),
    ]
    for fmt, text, constraint, count, bound in cases:
        with pytest.raises(library.InternetConstraintError) as raised:
            fmt.read(text)
        error: Any = raised.value
        assert (error.constraint, error.count, error.bound) == (constraint, count, bound)
        assert error.args[1:] == (constraint, bound, count)
        assert pickle.loads(pickle.dumps(error)).count == count
        # A range's count is of the range alone.
        if isinstance(text, str):
            with pytest.raises(library.InternetConstraintError) as ranged:
                fmt.read(smile + text + smile, 1, 1 + len(text))
            assert ranged.value.count == count  # type: ignore[attr-defined]
    # A write counts the text it would have written.
    long = IriFormat.STANDARD.read(f"a{smile}{smile}{smile}")
    with pytest.raises(library.IriConstraintError) as written:
        IriFormat(max_length=3).write(long)
    assert (written.value.count, written.value.bound) == (4, 3)
    with pytest.raises(library.IriConstraintError) as given:
        IriFormat(min_length=9).write_str(smile * 2)
    assert (given.value.count, given.value.bound) == (2, 9)
    # Every other constraint carries no count.
    with pytest.raises(library.IriConstraintError) as other:
        IriFormat(schemes=["b"]).read("a:b")
    assert (other.value.count, other.value.bound) == (None, None)
    with pytest.raises(library.UriTemplateConstraintError) as level:
        UriTemplateFormat(max_level=1).read("{+a}")
    assert (level.value.count, level.value.bound) == (None, 1)


class _Handed(Exception):
    """What a caller's refusal was handed after the format."""


class _Recorder:
    """A caller's refusal, of a read and of a write, that answers what each method is handed after
    the format."""

    def _handed(self, name: str, handed: tuple[Any, ...]) -> Exception:
        at = next(i for i, x in enumerate(handed) if type(x).__name__.endswith("Format"))
        return _Handed(name, *handed[at + 1 :])

    def syntax(self, *handed: Any) -> Exception:
        return self._handed("syntax", handed)

    def constraint(self, *handed: Any) -> Exception:
        return self._handed("constraint", handed)

    def length(self, *handed: Any) -> Exception:
        return self._handed("length", handed)

    def bound(self, *handed: Any) -> Exception:
        return self._handed("bound", handed)

    def host_bits(self, *handed: Any) -> Exception:
        return self._handed("host_bits", handed)

    def unwritable(self, *handed: Any) -> Exception:
        return self._handed("unwritable", handed)


# Each constraint of each constraint error: its format's options, a text it refuses, the figure
# found in the text where the hook is handed one, and the bound the error carries, of the options.
BOUNDS: list[tuple[type, dict[str, Any], str, str, int | None, int | None]] = [
    (HostPortFormat, {"min_port": 10}, "a:5", "MIN_PORT", 5, 10),
    (HostPortFormat, {"max_port": 10}, "a:50", "MAX_PORT", 50, 10),
    (HostPortFormat, {"min_port": 7, "max_port": 9}, "[::1]:65535", "MAX_PORT", 65535, 9),
    (Ipv4NetworkFormat, {"min_prefix": 8}, "0.0.0.0/4", "MIN_PREFIX", 4, 8),
    (Ipv4NetworkFormat, {"max_prefix": 8}, "10.0.0.0/9", "MAX_PREFIX", 9, 8),
    (Ipv6NetworkFormat, {"min_prefix": 64}, "::/0", "MIN_PREFIX", 0, 64),
    (Ipv6NetworkFormat, {"max_prefix": 8}, "::/9", "MAX_PREFIX", 9, 8),
    (Ipv4NetworkFormat, {}, "10.0.0.1/8", "ZERO_HOST_BITS", None, None),
    (Ipv6NetworkFormat, {}, "::1/64", "ZERO_HOST_BITS", None, None),
    (Ipv4NetworkFormat, {"within": ["10.0.0.0/8"]}, "11.0.0.0/8", "WITHIN", None, None),
    (Ipv6NetworkFormat, {"excluding": ["fe80::/10"]}, "fe80::/64", "EXCLUDING", None, None),
    (Ipv4AddressFormat, {"within": ["10.0.0.0/8"]}, "11.0.0.1", "WITHIN", None, None),
    (Ipv6AddressFormat, {"excluding": ["::/0"]}, "::1", "EXCLUDING", None, None),
    (UriTemplateFormat, {"max_level": 1}, "{+a}", "MAX_LEVEL", 2, 1),
    (UriTemplateFormat, {"max_level": 2}, "{.a}", "MAX_LEVEL", 3, 2),
    (UriTemplateFormat, {"max_level": 3}, "{a*}", "MAX_LEVEL", 4, 3),
    (IriFormat, {"schemes": ["b"]}, "a:b", "SCHEMES", None, None),
    (IriFormat, {"max_length": 2}, "a:b", "MAX_LENGTH", None, 2),
    (IriFormat, {}, "a:" + "b" * 8191, "MAX_LENGTH", None, 8192),
    (MailboxFormat, {"allow_dot_atom_domain": True, "min_length": 5}, "a@b", "MIN_LENGTH", None, 5),
    (UriTemplateFormat, {"max_length": 1}, "ab", "MAX_LENGTH", None, 1),
]


@pytest.mark.parametrize(("kind", "options", "text", "constraint", "found", "bound"), BOUNDS)
def test_a_constraint_refusal_carries_the_options_figure_as_its_bound_and_never_the_found(
    kind: type,
    options: dict[str, Any],
    text: str,
    constraint: str,
    found: int | None,
    bound: int | None,
) -> None:
    fmt = kind(**options)
    value = kind().read(text) if constraint not in ("MAX_LENGTH", "ZERO_HOST_BITS") else None
    calls: list[Callable[[], object]] = [lambda: fmt.read(text), lambda: fmt.write_str(text)]
    if value is not None:
        calls.append(lambda: fmt.write(value))
    for call in calls:
        with pytest.raises(library.InternetConstraintError) as raised:
            call()
        error: Any = raised.value
        assert error.constraint == constraint
        assert error.bound == bound
        assert type(error.bound) is type(bound)
        assert error.args[1:3] == (constraint, bound)
        assert pickle.loads(pickle.dumps(error)).bound == bound
        if found is not None and found != bound:
            assert str(found) not in str(error)
            assert found not in error.args
    # The caller's refusal is handed what it was: the figure found beside the bound.
    caller = kind(**options, read_refusal=_Recorder(), write_refusal=_Recorder())
    for call in (lambda: caller.read(text), lambda: caller.write_str(text)):
        with pytest.raises(_Handed) as handed:
            call()
        if found is not None:
            assert handed.value.args == ("bound", constraint, found, bound)
        elif bound is not None:
            assert handed.value.args[0:2] == ("length", constraint)
            assert handed.value.args[3] == bound
        elif constraint == "ZERO_HOST_BITS":
            assert handed.value.args[0] == "host_bits"
        else:
            assert handed.value.args[0:2] == ("constraint", constraint)


@pytest.mark.parametrize("character", WIDTHS)
def test_a_local_part_is_of_64_octets_whatever_its_characters_are(character: str) -> None:
    width = len(character.encode("utf-8"))
    whole = 64 // width
    kept = character * whole + "a" * (64 - whole * width)
    assert len(kept.encode("utf-8")) == 64
    over = kept + "a"
    fmt = MailboxFormat(allow_internationalized=True)
    assert fmt.read(kept + "@example.com").local_part == kept
    # One octet under is read as well.
    assert fmt.read(kept[:-1] + "@example.com").local_part == kept[:-1]
    with pytest.raises(library.MailboxSyntaxError) as raised:
        fmt.read(over + "@example.com")
    assert (raised.value.reason, raised.value.index) == ("LOCAL_PART_TOO_LONG", None)
    assert str(raised.value) == "the local part is longer than 64 octets"
    # Two characters that are octets of one standing together are no shortcut: 33 of U+00E9.
    with pytest.raises(library.MailboxSyntaxError) as wide:
        fmt.read("\u00e9" * 33 + "@example.com")
    assert wide.value.reason == "LOCAL_PART_TOO_LONG"
    assert MAILBOX.read("a" * 64 + "@example.com").local_part == "a" * 64
    with pytest.raises(library.MailboxSyntaxError) as ascii_over:
        MAILBOX.read("a" * 65 + "@example.com")
    assert ascii_over.value.reason == "LOCAL_PART_TOO_LONG"


def test_a_punycode_write_refuses_its_length_then_a_lone_surrogate_then_its_punycode() -> None:
    # The hub's order: the code points of the text, then a lone surrogate, before any of the text
    # is encoded, then the code points of its Punycode. punycode.value.17, .18, .14 to .16 and
    # punycode.length.value.2 of the hub's suite.
    lone = chr(0xD800)
    with pytest.raises(library.PunycodeLimitError) as long_text:
        library.encode_punycode("a" * 256 + lone)
    assert (long_text.value.limit, long_text.value.bound, long_text.value.index) == (
        "TOO_LONG",
        256,
        None,
    )
    han = "".join(chr(0x4E00 + 37 * n) for n in range(100))
    for text in (han + lone, lone, "a" + chr(0xDFFF), "a" + lone + "b"):
        with pytest.raises(library.InternetTextError) as surrogate:
            library.encode_punycode(text)
        assert surrogate.value.reason == "CODE_POINT"
        assert surrogate.value.args == ("the text holds a lone surrogate", "CODE_POINT")
        assert surrogate.value.__cause__ is None
        assert surrogate.value.__context__ is None
        assert not isinstance(surrogate.value, library.InternetError)
    with pytest.raises(library.PunycodeLimitError):
        library.encode_punycode(han)
    with pytest.raises(library.PunycodeLimitError) as long_code:
        library.encode_punycode("".join(chr(0x4E00 + 97 * n) for n in range(256)))
    assert long_code.value.index is None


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

    def counting(s: str, *, iri: bool, **options: bool) -> Any:
        judged.append(len(s))
        return real(s, iri=iri, **options)

    monkeypatch.setattr(_scan_reference, "scan_reference", counting)
    monkeypatch.setattr(
        importlib.import_module("ltr8.internet._formats_text"), "scan_reference", counting
    )
    for text in ("a" * 10**6, "\x00" * 10**6):
        with pytest.raises(library.IriConstraintError):
            URI.read(text)
        with pytest.raises(library.IriConstraintError):
            URI.write_str(text)
        assert not URI.is_valid(text)
    assert judged == []
    assert URI.is_valid("a")
    assert judged == [1]


def test_a_read_of_a_range_reads_the_range_and_copies_nothing_else() -> None:
    huge = "a" * 10**7 + "1.2.3.4" + "b" * 10**7
    tracemalloc.start()
    try:
        before = tracemalloc.get_traced_memory()[0]
        assert IPV4.read(huge, 10**7, 10**7 + 7) == ipaddress.IPv4Address("1.2.3.4")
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
            NAME.read(name)
        assert raised.value.reason == "LABEL_TOO_LONG"
    assert counted == []
    assert NAME.read("\u00fc" * 20 + ".a") is not None
    assert counted == [20]


def test_a_name_that_is_too_long_keeps_no_label() -> None:
    labels = ".".join(["a" * 63] * 4)
    with pytest.raises(library.HostSyntaxError) as raised:
        NAME.read(labels)
    assert (raised.value.reason, raised.value.index) == ("NAME_TOO_LONG", None)
    # A fault later in the text is the one that is reported: NAME_TOO_LONG is the last judged.
    with pytest.raises(library.HostSyntaxError) as later:
        NAME.read(labels + ".-")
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
    assert TEMPLATE.read(template).expand(variables) == expected
    assert TEMPLATE.read(template).expand(variables.get) == expected


def test_expansion_is_of_the_values_the_caller_gives() -> None:
    read = TEMPLATE.read("{a}{b}")
    assert read.expand({"a": ("x", "y"), "b": ["z"]}) == "x,yz"
    bads: list[Any] = [1, b"x", 1.5, True, object(), {1: "x"}, {"k": 1}, ["x", 1], [b"x"]]
    for bad in bads:
        with pytest.raises(TypeError):
            read.expand({"a": bad})
    with pytest.raises(UriTemplateExpansionError) as raised:
        TEMPLATE.read("{a}{b:3}").expand({"a": "1", "b": ["x"]})
    assert (raised.value.reason, raised.value.index) == ("PREFIX_OF_COMPOSITE", 4)
    assert (
        str(raised.value)
        == "the variable at index 4 of the template is a list or a map with a prefix"
    )
    # A lone surrogate beyond the prefix's cut is not expanded and refuses nothing.
    assert TEMPLATE.read("{a:1}").expand({"a": "x\ud800"}) == "x"
    with pytest.raises(UriTemplateExpansionError):
        TEMPLATE.read("{a:2}").expand({"a": "x\ud800"})
    assert TEMPLATE.read("{a}").level == 1
    assert TEMPLATE.read("{a,b}").level == 3
    assert TEMPLATE.read("{+a}").level == 2
    assert TEMPLATE.read("{a:3}").level == 4
    assert TEMPLATE.read("{a}{b}{a}").variables == ("a", "b")


def test_expansion_is_unbounded_and_the_library_adds_no_limit_to_it() -> None:
    template = TEMPLATE.read("{a}" * 2000)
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
    assert NAME.read("EXAMPLE.Com").ascii == "example.com"
    # Only the ASCII letters fold: the Kelvin sign is no K.
    with pytest.raises(library.HostSyntaxError) as kelvin:
        NAME.read("\u212a.example")
    assert kelvin.value.reason == "NOT_NFC"
    assert NAME.read("xn--bcher-kva.example").unicode == "b\u00fccher.example"
    assert NAME.read("b\u00fccher.example").ascii == "xn--bcher-kva.example"
    assert NAME.read("xn--bcher-kva.example") == NAME.read("b\u00fccher.example")
    # Bidi: a name that reads right to left is judged whole.
    with pytest.raises(library.HostSyntaxError) as bidi:
        NAME.read("b.1a.\u05d0")
    assert (bidi.value.reason, bidi.value.index) == ("BIDI_RULE", 2)
    assert NAME.read("\u05d0.\u05d1").unicode == "\u05d0.\u05d1"
    # Join controls need their context.
    assert NAME.read("\u0915\u094d\u200d\u0937").unicode == "\u0915\u094d\u200d\u0937"
    with pytest.raises(library.HostSyntaxError) as joiner:
        NAME.read("a\u200d")
    assert (joiner.value.reason, joiner.value.index) == ("CHARACTER_NOT_PERMITTED", 1)
    # Punycode that overflows or decodes to ASCII is no A-label.
    for label in ("xn--a-", "xn--99999999999999", "xn--"):
        with pytest.raises(library.HostSyntaxError) as raised:
            NAME.read(label)
        assert raised.value.reason == "NOT_AN_A_LABEL"
    assert library.encode_punycode("b\u00fccher") == "bcher-kva"
    assert library.decode_punycode("bcher-kva") == "b\u00fccher"
    with pytest.raises(ValueError, match="longer than 256"):
        library.encode_punycode("".join(chr(0x4E00 + 97 * n) for n in range(250)))
    with pytest.raises(library.InternetTextError, match="lone surrogate"):
        library.encode_punycode("\ud800")
    assert library.try_decode_punycode("a" * 300) is None
    assert isinstance(HOST.read("[::1]"), ipaddress.IPv6Address)
    assert isinstance(HOST.read("1.2.3.4"), ipaddress.IPv4Address)
    assert isinstance(HOST.read("1.2.3.4.example"), HostName)
    assert HOST_PORT.read("[::1]:80").host == ipaddress.IPv6Address("::1")
    assert str(HOST_PORT.read("[::1]:80")) == "[::1]:80"
    assert HOST_PORT.write(HOST_PORT.read("[::1]:80")) == "[::1]:80"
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
    assert _peak(IriFormat(max_length=65536).read, reference) < 8 * len(reference.encode())
    names = ".".join(["\u00fc"] * 200_000)
    assert _peak(NAME.try_read, names) < 8 * len(names.encode())
    template = "{a}" * 20000
    assert _peak(UriTemplateFormat(max_length=65536).read, template) < 16 * len(template)
    assert _peak(IPV4.read, "1.2.3.4") < 4096
    assert sys.version_info >= (3, 12)
    assert ModuleType is not None


# The octets that cost a read of octets most: the octets' own U+FFFD beside ill-formed sequences,
# which a decoder that does not tell the two apart must read one at a time, and runs of each kind
# of subpart, whose octet indexes a refusal finds.
HARD_OCTETS = [
    b"\xef\xbf\xbd" + b"\xff" * (100_000 - 3),
    (b"\xef\xbf\xbd\xff" * 25_000),
    b"\xed\xa0\x80" * 33_333 + b"\xff",
    (b"\xe1\x80" + b"\xef\xbf\xbd") * 20_000,
    b"1.2.3.4/" + b"\xf0\x90\x80" * 33_330 + b"\xff" * 2,
    b"[" + b"\xff\xef\xbf\xbd" * 24_999 + b"\xff" * 3,
]
# The formats of no bound on the length, and of one, whose refusal counts the code points.
UNBOUNDED: list[Any] = [EUI48, EUI64, IPV4, IPV6, NETWORK4, Ipv6NetworkFormat.STANDARD]
UNBOUNDED += [NAME, HOST, HOST_PORT, MAILBOX]
BOUNDED: list[Any] = [URI, IRI, MailboxFormat(allow_dot_atom_domain=True, max_length=8192)]
BOUNDED += [IriFormat(max_length=65536)]
# Each read of octets, the quiet read beside it, and whether it is bounded.
OCTET_READS: list[tuple[Callable[[bytes], object], Callable[[bytes], object], bool]] = [
    *((fmt.read, fmt.is_valid, False) for fmt in UNBOUNDED),
    *((fmt.read, fmt.try_read, True) for fmt in BOUNDED),
    (parse_ipv4_network, library.is_ipv4_network, False),
    (parse_ipv6_network, library.try_parse_ipv6_network, False),
]


def _calls(read: Callable[[bytes], object], octets: bytes) -> list[str]:
    """The functions, of Python and of the host, that a read of the octets calls, in order."""
    called: list[str] = []

    def profile(frame: Any, event: str, arg: Any) -> None:
        if event == "call":
            called.append(f"{frame.f_code.co_filename}:{frame.f_code.co_name}")
        elif event == "c_call":
            called.append(getattr(arg, "__qualname__", repr(arg)))

    sys.setprofile(profile)
    try:
        with contextlib.suppress(ValueError):
            read(octets)
    finally:
        sys.setprofile(None)
    return called


@pytest.mark.parametrize(("read", "quiet", "bounded"), OCTET_READS)
def test_a_read_of_100_000_octets_makes_as_many_calls_as_one_of_1_000(
    read: Callable[[bytes], object], quiet: Callable[[bytes], object], bounded: bool
) -> None:
    # A read that decodes a subpart at a time, or walks from the start for each index, calls a
    # function for each subpart, and takes a second here; the read decodes the range once, and
    # finds an index once. ``scripts/measure.py`` times the same octets, since no test reads a
    # clock. A refusal of a length counts the code points by ltr8-unicode-units, a piece of 16,384
    # octets at a time; no other read, and no quiet read, calls it.
    for octets in HARD_OCTETS:
        assert len(octets) == 100_000
        cut = octets[: 1000 - len(octets[:1000]) % 12]
        for ask in (read, quiet):
            many = _calls(ask, octets)
            assert len(many) < 200, (octets[:12], len(many))
            if ask is quiet or not bounded:
                assert not [call for call in many if "unicode_units" in call]
            if ask is quiet:
                # A quiet read finds no index among the octets: only a refusal asks where it is.
                assert not [call for call in many if call.endswith(":octet_index")]
            if not bounded:
                # The same octets cut to a hundredth, at a whole sequence, take the same calls.
                assert len(many) == len(_calls(ask, cut)), (octets[:12], ask)


@pytest.mark.parametrize("fmt", BOUNDED)
def test_octets_past_four_times_the_bound_are_refused_before_they_are_decoded(fmt: Any) -> None:
    # A code point is four octets at most, so octets past four times the bound are past it. Their
    # decoded text would hold 4 MB; the refusal counts the code points a piece at a time.
    octets = b"\xff" * 1_000_000
    for ask in (fmt.is_valid, fmt.try_read, fmt.read):
        tracemalloc.start()
        try:
            with contextlib.suppress(ValueError):
                ask(octets)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 128 * 1024, (ask, peak)


FOUR_OCTETS = "\U0001f600"


@pytest.mark.parametrize(
    "fmt",
    [
        IriFormat(max_length=10),
        IriFormat(grammar="uri", max_length=10),
        MailboxFormat(allow_dot_atom_domain=True, max_length=10),
    ],
)
def test_octets_of_four_octet_characters_within_the_bound_are_read_as_their_text(fmt: Any) -> None:
    # Octets more than three times the bound may still be within it, up to four times: the size
    # settles only what is past four times. Each text is ten code points or fewer, of 31 to 40
    # octets, and is read as its text is, to its value or to the same refusal, which is no length.
    for text in ("s:/" + FOUR_OCTETS * 7, "a@" + FOUR_OCTETS * 8, FOUR_OCTETS * 10):
        octets = text.encode()
        assert len(text) <= 10, text
        assert 30 < len(octets) <= 40, text
        answer = _answer(fmt.read, text)
        assert _answer(fmt.read, octets) == answer
        assert _answer(fmt.read, memoryview(octets)) == answer
        assert fmt.try_read(octets) == fmt.try_read(text)
        assert fmt.is_valid(octets) is fmt.is_valid(text)
        assert "MAX_LENGTH" not in str(answer)
    # One code point more is past the bound, as a text and as its octets alike.
    longer = FOUR_OCTETS * 11
    refused = _answer(fmt.read, longer)
    assert _answer(fmt.read, longer.encode()) == refused
    assert refused[1][1:] == ("MAX_LENGTH", 10, 11)  # type: ignore[index]
    assert fmt.try_read(longer.encode()) is None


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
        lambda: Ipv6NetworkFormat().write(ZONED_NETWORK),
        lambda: Ipv6NetworkFormat(max_prefix=64).write(ZONED_NETWORK),
        lambda: Ipv6AddressFormat(within=[ZONED_NETWORK]),
        lambda: Ipv6AddressFormat(excluding=[ZONED_NETWORK]),
        lambda: Ipv6AddressFormat(within=[ZONED_INTERFACE]),
        lambda: Ipv6NetworkFormat(within=[ZONED_NETWORK]),
        lambda: Ipv6NetworkFormat(excluding=[ZONED_NETWORK]),
        lambda: Ipv6NetworkFormat(excluding=[ZONED_INTERFACE]),
    ):
        with pytest.raises(ValueError, match="zone identifier"):
            take()
    assert not Ipv6NetworkFormat().is_writable(ZONED_NETWORK)
    # An interface is no network, which a network format writes.
    with pytest.raises(TypeError):
        Ipv6NetworkFormat().write(ZONED_INTERFACE)  # type: ignore[arg-type]


def test_an_interface_is_no_address() -> None:
    for interface in (ipaddress.IPv4Interface("1.2.3.4/8"), ipaddress.IPv6Interface("::1/64")):
        for take in (
            lambda i=interface: address_text(i),
            lambda i=interface: HOST.write(i),
            lambda i=interface: HostPort(i),
            lambda i=interface: IPV4.write(i),
            lambda i=interface: IPV6.write(i),
            lambda i=interface: IPV4.is_writable(i),
            lambda i=interface: IPV6.is_writable(i),
        ):
            with pytest.raises(TypeError):
                take()
    assert address_text(ipaddress.IPv4Address("1.2.3.4")) == "1.2.3.4"


def test_the_writer_of_an_eui_takes_its_width_and_no_other() -> None:
    assert EUI48.write(b"\x00\x01\x02\x03\x04\xff") == "00-01-02-03-04-FF"
    assert EUI64.write(bytearray(b"\x00" * 7 + b"\xab")) == "00-00-00-00-00-00-00-AB"
    assert EUI48.write(memoryview(b"\x01" * 6)) == "01-01-01-01-01-01"
    assert EUI48.write_int(0xFF) == "00-00-00-00-00-FF" == EUI48.write_value(0xFF)
    assert EUI64.write_int(2**64 - 1) == "FF-FF-FF-FF-FF-FF-FF-FF"
    for fmt, counts, top in ((EUI48, (0, 5, 7, 8), 2**48), (EUI64, (6, 7, 9), 2**64)):
        for count in counts:
            assert not fmt.is_writable(bytes(count))
            with pytest.raises(InternetTextError, match="another width") as raised:
                fmt.write(bytes(count))
            assert raised.value.reason == "EUI_WIDTH"
        for bits in (-1, top):
            assert not fmt.is_writable_int(bits)
            with pytest.raises(InternetTextError) as past:
                fmt.write_int(bits)
            assert past.value.reason == "EUI_WIDTH"
    for bad in ("00-00-00-00-00-00", None, 6, [0] * 6):
        with pytest.raises(TypeError):
            EUI48.write(bad)  # type: ignore[arg-type]
    for bad_bits in (True, 1.0, "1", None):
        with pytest.raises(TypeError):
            EUI48.write_int(bad_bits)  # type: ignore[arg-type]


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
    assert URI.read("abcdef", 5, 2) == URI.read("")
    assert URI.read_str("abcdef", 5, 2) == ""
    with pytest.raises(InternetConstraintError):
        IriFormat(grammar="uri", min_length=1).read("abcdef", 5, 2)
    assert IPV4.is_valid("1.2.3.4", 9, 3) is False


def _each_subpart(octets: bytes) -> tuple[str, list[int]]:
    """
    The reference: the text that octets read as and where each code point begins, found by the
    judgement of UTF-8 of ltr8-unicode-units, one sequence at a time.
    """
    pieces: list[str] = []
    starts: list[int] = []
    at = 0
    while at < len(octets):
        starts.append(at)
        refusal = utf8_refusal(octets, at)
        if refusal is not None and refusal.index == at:
            pieces.append(SUBPART)
            at += refusal.length
            continue
        stop = len(octets) if refusal is None else refusal.index
        character = octets[at:stop].decode("utf-8")[0]
        pieces.append(character)
        at += len(character.encode())
    starts.append(len(octets))
    return "".join(pieces), starts


def test_the_decoder_of_octets_reads_each_maximal_subpart_as_the_unicode_standard_does() -> None:
    pieces = [b"a", b"\xc3\xa9", b"\xe2\x82\xac", b"\xf0\x9f\x98\x80", b"\xef\xbf\xbd"]
    broken = [
        b"\x80",
        b"\xbf",
        b"\xc0\xaf",
        b"\xc2",
        b"\xe0\x80",
        b"\xe0\xa0",
        b"\xe2\x82",
        b"\xed\xa0\x80",
        b"\xed\x9f",
        b"\xef\xbf",
        b"\xf0\x90\x80",
        b"\xf0\x80",
        b"\xf3\x80",
        b"\xf4\x8f\xbf",
        b"\xf4\x90",
        b"\xf5",
        b"\xff",
    ]
    rng = random.Random(3629)
    for _ in range(5000):
        octets = b"".join(rng.choice(pieces + broken) for _ in range(rng.randrange(0, 12)))
        text, starts = _each_subpart(octets)
        view = memoryview(octets)
        assert decoded(view, 0, len(octets)) == text
        assert [octet_index(view, 0, len(octets), i) for i in range(len(starts))] == starts
        # A range of larger octets reads as the range alone, its index counted from their start.
        wide = memoryview(b"\xf0\x9f\x98\x80\xff" + octets + b"\xe2\x82")
        assert decoded(wide, 5, 5 + len(octets)) == text
        assert octet_index(wide, 5, 5 + len(octets), len(text)) == 5 + len(octets)
    # Octets that hold every noncharacter that might stand in for their own U+FFFD, and that hold
    # every one but one.
    stands_in = "".join(map(chr, range(0xFDD0, 0xFDF0))).encode()
    for _ in range(200):
        octets = b"".join(rng.choice(pieces + broken) for _ in range(rng.randrange(0, 12)))
        for crowded in (stands_in + octets, stands_in.replace("\ufdd7".encode(), b"") + octets):
            assert decoded(memoryview(crowded), 0, len(crowded)) == _each_subpart(crowded)[0]
    # Every sequence of up to three octets of the octets that tell sequences apart.
    alphabet = [0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBD, 0xBF, 0xC0, 0xC2, 0xDF]
    alphabet += [0xE0, 0xE1, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF]
    for first in alphabet:
        for second in alphabet:
            for third in alphabet:
                octets = bytes([first, second, third, 0x80, 0xBF])
                text, starts = _each_subpart(octets)
                view = memoryview(octets)
                assert decoded(view, 0, 5) == text
                assert [octet_index(view, 0, 5, i) for i in range(len(starts))] == starts


# The four options that narrow a read, at their edges: each text with the option and without it,
# the reason and the index of each, or None where the text is read. A label of 58 ``a`` and one
# beyond ASCII is short enough to be judged, and one of 60 beyond ASCII is too long by its size.
_E = "\u00e9"
_U = "\u00fc"
_NARROWED: list[tuple[Any, str, tuple[str, int] | None, tuple[str, int] | None]] = [
    (HostNameFormat(refuse_idn=True), f"a.b{_U}cher", ("INTERNATIONALIZED_LABEL", 2), None),
    (
        HostNameFormat(refuse_idn=True),
        "XN--BCHER-KVA.example",
        ("INTERNATIONALIZED_LABEL", 0),
        None,
    ),
    (HostNameFormat(refuse_idn=True), "a.xN--bcher-kva", ("INTERNATIONALIZED_LABEL", 2), None),
    (
        HostNameFormat(refuse_idn=True),
        "xn--zz.example",
        ("INTERNATIONALIZED_LABEL", 0),
        ("NOT_AN_A_LABEL", 0),
    ),
    (
        HostNameFormat(refuse_idn=True),
        "B\u00dcCHER.example",
        ("INTERNATIONALIZED_LABEL", 0),
        ("CHARACTER_NOT_PERMITTED", 1),
    ),
    (
        HostNameFormat(refuse_idn=True),
        "a" * 58 + _E + ".a",
        ("INTERNATIONALIZED_LABEL", 0),
        ("LABEL_TOO_LONG", 0),
    ),
    (HostNameFormat(refuse_idn=True), _E * 60 + ".a", ("LABEL_TOO_LONG", 0), ("LABEL_TOO_LONG", 0)),
    (
        HostNameFormat(refuse_idn=True),
        "xn--" + "a" * 60 + ".b",
        ("LABEL_TOO_LONG", 0),
        ("LABEL_TOO_LONG", 0),
    ),
    (
        HostNameFormat(refuse_idn=True),
        "ab--c.example",
        ("RESERVED_HYPHENS", 2),
        ("RESERVED_HYPHENS", 2),
    ),
    (HostNameFormat(refuse_idn=True), "axn--b.example", None, None),
    (
        HostNameFormat(refuse_idn=True),
        f"b{_U}cher.example.",
        ("TRAILING_DOT", 14),
        ("TRAILING_DOT", 14),
    ),
    (
        HostNameFormat(refuse_idn=True),
        f"b{_U}cher%41",
        ("PERCENT_ENCODED", 6),
        ("PERCENT_ENCODED", 6),
    ),
    (
        HostNameFormat(refuse_idn=True),
        f"a_b.b{_U}cher",
        ("LABEL_CHARACTER", 1),
        ("LABEL_CHARACTER", 1),
    ),
    (
        HostNameFormat(refuse_idn=True),
        f"b{_U}cher..a",
        ("INTERNATIONALIZED_LABEL", 0),
        ("EMPTY_LABEL", 7),
    ),
    (HostNameFormat(refuse_idn=True), "a_b..c", ("LABEL_CHARACTER", 1), ("LABEL_CHARACTER", 1)),
    (
        HostNameFormat(refuse_idn=True),
        f"b{_U}cher.123",
        ("INTERNATIONALIZED_LABEL", 0),
        ("LAST_LABEL_DIGIT", 7),
    ),
    (
        HostNameFormat(refuse_idn=True),
        "a" + LONE + ".b",
        ("INTERNATIONALIZED_LABEL", 0),
        ("CHARACTER_NOT_PERMITTED", 1),
    ),
    (HostPortFormat(refuse_idn=True), f"a.b{_U}cher:80", ("HOST", 2), None),
    (HostPortFormat(refuse_idn=True), f"b{_U}cher.example:x", ("HOST", 0), ("PORT", 15)),
    (
        HostPortFormat(refuse_idn=True),
        f"b{_U}cher:a:b",
        ("UNBRACKETED_IPV6", 8),
        ("UNBRACKETED_IPV6", 8),
    ),
    (HostPortFormat(refuse_idn=True), "[::1]:80", None, None),
    (HostPortFormat(refuse_no_port=True), f"b{_U}cher.example:", ("MISSING_PORT", 15), None),
    (HostPortFormat(refuse_no_port=True), "192.0.2.1", ("MISSING_PORT", 9), None),
    (HostPortFormat(refuse_no_port=True), "[::1]:", ("MISSING_PORT", 6), None),
    (HostPortFormat(refuse_no_port=True), "example.com:x", ("PORT", 12), ("PORT", 12)),
    (HostPortFormat(refuse_no_port=True), "a_b", ("HOST", 1), ("HOST", 1)),
    (HostPortFormat(refuse_no_port=True, max_port=10), "a", ("MISSING_PORT", 1), None),
    (
        IriFormat(refuse_relative=True),
        "ht tp://x",
        ("MISSING_SCHEME", 0),
        ("COLON_IN_FIRST_SEGMENT", 5),
    ),
    (IriFormat(refuse_relative=True), "", ("MISSING_SCHEME", 0), None),
    (IriFormat(refuse_relative=True), "a<b", ("MISSING_SCHEME", 0), ("CHARACTER", 1)),
    (IriFormat(refuse_relative=True), "s:a#b#c", ("CHARACTER", 5), ("CHARACTER", 5)),
    (IriFormat(refuse_relative=True, refuse_fragment=True), "#f", ("MISSING_SCHEME", 0), None),
    (IriFormat(refuse_fragment=True), "#", ("FRAGMENT", 0), None),
    (IriFormat(refuse_fragment=True), "s:a#b#c", ("FRAGMENT", 3), ("CHARACTER", 5)),
    (IriFormat(refuse_fragment=True), "s:a<#f", ("CHARACTER", 3), ("CHARACTER", 3)),
    (IriFormat(refuse_fragment=True), "s:?q#f", ("FRAGMENT", 4), None),
    (IriFormat(refuse_fragment=True), "s:#" + _E, ("FRAGMENT", 2), None),
    (IriFormat(refuse_fragment=True, schemes=["x"]), "#f", ("FRAGMENT", 0), None),
    (
        IriFormat(grammar="uri", refuse_fragment=True),
        "s:#" + _E,
        ("NON_ASCII", 3),
        ("NON_ASCII", 3),
    ),
    (IriFormat(grammar="uri", refuse_relative=True), "a" + _E, ("NON_ASCII", 1), ("NON_ASCII", 1)),
]


@pytest.mark.parametrize(("fmt", "text", "narrowed", "plain"), _NARROWED)
def test_the_options_that_narrow_a_read_refuse_at_their_edges(
    fmt: Any, text: str, narrowed: tuple[str, int] | None, plain: tuple[str, int] | None
) -> None:
    wide = type(fmt)(grammar=fmt.grammar) if type(fmt) is IriFormat else type(fmt)()
    for made, answer in ((fmt, narrowed), (wide, plain)):
        if answer is None:
            assert made.is_valid(text), (made, text)
            assert made.write_str(text) == text
            continue
        with pytest.raises(InternetSyntaxError) as raised:
            made.read(text)
        assert (raised.value.reason, raised.value.index) == answer, (made, text)
        with pytest.raises(InternetSyntaxError) as written:
            made.write_str(text)
        assert (written.value.reason, written.value.index) == answer
    # Octets are judged alike, the index counting octets, a maximal subpart beyond ASCII too.
    if narrowed is not None and LONE not in text:
        with pytest.raises(InternetSyntaxError) as octets:
            fmt.read(text.encode())
        assert octets.value.reason == narrowed[0]
        assert octets.value.index == len(text[: narrowed[1]].encode())


def test_an_ill_formed_octet_is_beyond_ascii_under_refuse_idn() -> None:
    for given, at in ((b"a\xff.b", 0), (b"a.b\xed\xa0\x80", 2), (b"a.\xc0", 2)):
        with pytest.raises(library.HostSyntaxError) as raised:
            HostNameFormat(refuse_idn=True).read(given)
        assert (raised.value.reason, raised.value.index) == ("INTERNATIONALIZED_LABEL", at)
        with pytest.raises(library.HostPortSyntaxError) as port:
            HostPortFormat(refuse_idn=True).read(given + b":1")
        assert (port.value.reason, port.value.index) == ("HOST", at)
