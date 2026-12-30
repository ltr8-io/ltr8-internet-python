"""
What a format does that no case of the suite states: each read and write, the refusals it hands
the text and the figures to, its quiet reads, a value function, the write rule, and what its
refusals' protocols name.
"""

import inspect
import pickle
import sys
import typing
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from functools import partial
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from typing import Any

import pytest

import ltr8.internet as library
from ltr8.internet import (
    EuiFormat,
    HostFormat,
    HostName,
    HostNameFormat,
    HostPort,
    HostPortFormat,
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
    UriTemplateFormat,
)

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
URI = IriFormat(grammar="uri")
# The library, typed loosely, to call a format with what its hints refuse.
LOOSE: Any = library
EUI48 = EuiFormat.STANDARD
EUI64 = EuiFormat(width="eui64")
NETWORK6 = Ipv6NetworkFormat.STANDARD


class Answered(Exception):
    """What a refusal of the caller's answers: the method called and all it was handed."""

    def __init__(self, method: str, handed: tuple[Any, ...]) -> None:
        super().__init__(method)
        self.method = method
        self.handed = handed


class Recorder:
    """A refusal of the caller's: each method answers ``Answered``, and is counted."""

    def __init__(self, kind: type[Any], protocol: str) -> None:
        self.calls: list[str] = []
        self.protocol = getattr(kind, protocol)

    def __getattr__(self, method: str) -> Callable[..., Answered]:
        if method.startswith("_"):
            raise AttributeError(method)
        wanted = getattr(self.protocol, method, None)
        if wanted is None:
            raise AttributeError(method)
        # The protocol's own signature is what the format must call: so many, by position.
        count = len(inspect.signature(wanted).parameters) - 1

        def refuse(*handed: Any, **named: Any) -> Answered:
            assert not named, f"{method} was called by name"
            assert len(handed) == count, f"{method} was handed {len(handed)}, and not {count}"
            self.calls.append(method)
            return Answered(method, handed)

        return refuse


def recorded(kind: type[Any], **options: Any) -> tuple[Any, Recorder, Recorder]:
    reading, writing = Recorder(kind, "ReadRefusal"), Recorder(kind, "WriteRefusal")
    return kind(**options, read_refusal=reading, write_refusal=writing), reading, writing


def refused(call: Callable[[], object]) -> Answered:
    with pytest.raises(Answered) as raised:
        call()
    assert raised.value.__context__ is None
    return raised.value


# Each read and write of the format's own type.


def test_each_format_reads_and_writes_its_own_type() -> None:
    cases: list[tuple[Any, str, object, str]] = [
        (
            EuiFormat.STANDARD,
            "aa:BB:cc:dd:ee:ff",
            bytes.fromhex("aabbccddeeff"),
            "AA-BB-CC-DD-EE-FF",
        ),
        (
            EuiFormat(width="eui64"),
            "00-00-00-00-00-00-00-01",
            bytes(7) + b"\x01",
            "00-00-00-00-00-00-00-01",
        ),
        (Ipv4AddressFormat.STANDARD, "192.0.2.1", IPv4Address("192.0.2.1"), "192.0.2.1"),
        (Ipv6AddressFormat.STANDARD, "2001:DB8::0:1", IPv6Address("2001:db8::1"), "2001:db8::1"),
        (Ipv4NetworkFormat.STANDARD, "10.0.0.0/8", IPv4Network("10.0.0.0/8"), "10.0.0.0/8"),
        (
            Ipv6NetworkFormat.STANDARD,
            "2001:DB8::/32",
            IPv6Network("2001:db8::/32"),
            "2001:db8::/32",
        ),
        (HostFormat.STANDARD, "[::1]", IPv6Address("::1"), "::1"),
        (HostFormat.STANDARD, "192.0.2.1", IPv4Address("192.0.2.1"), "192.0.2.1"),
    ]
    for fmt, text, value, written in cases:
        assert fmt.read(text) == value
        assert type(fmt.read(text)) is type(value)
        assert fmt.try_read(text) == value
        assert fmt.write(value) == written
        assert fmt.is_writable(value)
        assert fmt.read(written) == value
        assert fmt.read_str(text) == text
    name = HostNameFormat.STANDARD.read("B\u00fccher.Example")
    assert (name.ascii, name.unicode) == ("xn--bcher-kva.example", "b\u00fccher.example")
    assert HostNameFormat.STANDARD.write(name) == "b\u00fccher.example"
    assert HostFormat.STANDARD.write(name) == "b\u00fccher.example"
    host_port = HostPortFormat.STANDARD.read("[2001:db8::1]:08080")
    assert host_port == HostPort(IPv6Address("2001:db8::1"), 8080)
    assert HostPortFormat.STANDARD.write(host_port) == "[2001:db8::1]:8080"
    mailbox = MailboxFormat.STANDARD.read("a.b@example.com")
    assert (mailbox.local_part, mailbox.domain) == ("a.b", "example.com")
    assert MailboxFormat.STANDARD.write(mailbox) == "a.b@example.com"
    reference = IriFormat.STANDARD.read("HTTP://h/\u00fc?q#f")
    assert type(reference) is Iri
    assert (reference.scheme, reference.path, reference.query) == ("HTTP", "/\u00fc", "q")
    assert IriFormat.STANDARD.write(reference) == "HTTP://h/\u00fc?q#f"
    template = UriTemplateFormat.STANDARD.read("{+a}{b}")
    assert type(template) is UriTemplate
    assert UriTemplateFormat.STANDARD.write(template) == "{+a}{b}"
    assert EuiFormat.STANDARD.read_int("00-00-00-00-01-00") == 256
    assert EuiFormat.STANDARD.try_read_int("00-00-00-00-01-0") is None


def test_a_read_value_is_handed_the_parts_by_position_once_and_only_for_a_text_read() -> None:
    calls: list[tuple[Any, ...]] = []

    def record(*parts: Any) -> tuple[Any, ...]:
        calls.append(parts)
        return parts

    v4 = Ipv4AddressFormat.STANDARD
    assert v4.read_value("x1.2.3.4", record, 1) == (0x01020304,)
    assert Ipv6AddressFormat.STANDARD.read_value("::1", record) == (1,)
    assert Ipv4NetworkFormat.STANDARD.read_value("10.0.0.0/8", record) == (0x0A000000, 8)
    assert Ipv6NetworkFormat.STANDARD.read_value("::/0", record) == (0, 0)
    assert EuiFormat.STANDARD.read_value("00-00-00-00-00-0A", record) == (10,)
    assert HostNameFormat.STANDARD.read_value("B\u00fccher", record) == (
        "xn--bcher-kva",
        "b\u00fccher",
    )
    assert MailboxFormat.STANDARD.read_value("a@b.example", record) == ("a", "b.example")
    assert IriFormat.STANDARD.read_value("s://u@h:1/p?q#f", record) == (
        "s",
        "u",
        "h",
        "reg-name",
        "1",
        "/p",
        "q",
        "f",
    )
    assert URI.read_value("/p", record) == (None, None, None, None, None, "/p", None, None)
    assert UriTemplateFormat.STANDARD.read_value("{a}{b}{a}", record) == (1, ("a", "b"))
    assert len(calls) == 10
    # The three functions of a host, each for its own kind, and a host and port hands its port.
    host = HostFormat.STANDARD

    def name(a: str, u: str) -> str:
        return f"name {a}"

    def four(bits: int) -> str:
        return f"v4 {bits}"

    def six(bits: int) -> str:
        return f"v6 {bits}"

    assert host.read_value("a.example", name, four, six) == "name a.example"
    assert host.read_value("0.0.0.1", name, four, six) == "v4 1"
    assert host.read_value("[::2]", name, four, six) == "v6 2"
    assert host.try_read_value("[::2", name, four, six) is None
    ports = HostPortFormat.STANDARD
    assert ports.read_value("a:1", record, record, record) == ("a", "a", 1)
    assert ports.read_value("1.2.3.4", record, record, record) == (0x01020304, None)
    assert ports.read_value("[::1]:0", record, record, record) == (1, 0)
    # A refused text calls no function.
    calls.clear()
    for fmt, text in (
        (v4, "1.2.3"),
        (Ipv4NetworkFormat(max_prefix=4), "10.0.0.0/8"),
        (IriFormat(max_length=2), "abc"),
        (UriTemplateFormat(max_level=1), "{+a}"),
    ):
        assert fmt.try_read_value(text, record) is None
        with pytest.raises(library.InternetError):
            fmt.read_value(text, record)
    assert calls == []


def test_a_value_function_that_answers_none_is_a_type_error() -> None:
    def nothing(*parts: Any) -> None:
        return None

    formats: list[tuple[Any, str]] = [
        (Ipv4AddressFormat.STANDARD, "1.2.3.4"),
        (Ipv4NetworkFormat.STANDARD, "10.0.0.0/8"),
        (EuiFormat.STANDARD, "00-00-00-00-00-00"),
        (HostNameFormat.STANDARD, "a"),
        (MailboxFormat.STANDARD, "a@b"),
        (IriFormat.STANDARD, "a"),
        (UriTemplateFormat.STANDARD, "a"),
    ]
    for fmt, text in formats:
        for read in (fmt.read_value, fmt.try_read_value):
            with pytest.raises(TypeError, match="answered None"):
                read(text, nothing)
    for read in (HostFormat.STANDARD.read_value, HostFormat.STANDARD.try_read_value):
        with pytest.raises(TypeError, match="answered None"):
            read("a", nothing, nothing, nothing)
    with pytest.raises(TypeError, match="answered None"):
        HostPortFormat.STANDARD.read_value("[::1]:1", nothing, nothing, nothing)


# The refusals of a read and a write.


def test_a_read_refusal_is_handed_the_very_text_the_range_the_format_and_why() -> None:
    text = "\u00e9\U0001f600 ab"
    cases: list[tuple[type[Any], dict[str, Any], str, str, tuple[Any, ...]]] = [
        (EuiFormat, {}, "00-00-00-00-00-0x", "syntax", ("DIGIT", 16)),
        (Ipv4AddressFormat, {}, "1.2.3.x", "syntax", ("UNEXPECTED_CHARACTER", 6)),
        (Ipv4AddressFormat, {"within": ["10.0.0.0/8"]}, "1.2.3.4", "constraint", ("WITHIN",)),
        (Ipv6AddressFormat, {"excluding": ["::/0"]}, "::1", "constraint", ("EXCLUDING",)),
        (Ipv4NetworkFormat, {}, "10.0.0.1/8", "host_bits", (8,)),
        (Ipv4NetworkFormat, {"min_prefix": 9}, "10.0.0.0/8", "bound", ("MIN_PREFIX", 8, 9)),
        (Ipv6NetworkFormat, {"max_prefix": 7}, "::/8", "bound", ("MAX_PREFIX", 8, 7)),
        (Ipv6NetworkFormat, {"within": ["::/64"]}, "::/8", "constraint", ("WITHIN",)),
        (HostNameFormat, {}, "a..b", "syntax", ("EMPTY_LABEL", 2)),
        (
            HostNameFormat,
            {"refuse_idn": True},
            "a.\u00fc",
            "syntax",
            ("INTERNATIONALIZED_LABEL", 2),
        ),
        (HostFormat, {}, "[::1", "syntax", ("NOT_IPV6", 4)),
        (HostPortFormat, {}, "a:x", "syntax", ("PORT", 2, None)),
        (
            HostPortFormat,
            {"refuse_idn": True},
            "a.XN--a:1",
            "syntax",
            ("HOST", 2, "INTERNATIONALIZED_LABEL"),
        ),
        (HostPortFormat, {}, "a.XN--a:1", "syntax", ("HOST", 2, "CHARACTER_NOT_PERMITTED")),
        (HostPortFormat, {"refuse_no_port": True}, "a:", "syntax", ("MISSING_PORT", 2, None)),
        (HostPortFormat, {"max_port": 79}, "a:80", "bound", ("MAX_PORT", 80, 79)),
        (HostPortFormat, {"min_port": 81}, "a:80", "bound", ("MIN_PORT", 80, 81)),
        (MailboxFormat, {}, "ab", "syntax", ("MISSING_AT", 2)),
        (
            MailboxFormat,
            {"allow_dot_atom_domain": True, "max_length": 3},
            "a@\U0001f600c",
            "length",
            ("MAX_LENGTH", 4, 3),
        ),
        (IriFormat, {"min_length": 5}, "a\U0001f600", "length", ("MIN_LENGTH", 2, 5)),
        (IriFormat, {"schemes": ["b"]}, "a:x", "constraint", ("SCHEMES", 1)),
        (IriFormat, {"refuse_relative": True}, "/x", "syntax", ("MISSING_SCHEME", 0)),
        (IriFormat, {"refuse_fragment": True}, "ab:#", "syntax", ("FRAGMENT", 3)),
        (IriFormat, {"grammar": "uri"}, "\u00e9", "syntax", ("NON_ASCII", 0)),
        (UriTemplateFormat, {}, "{a", "syntax", ("UNCLOSED_EXPRESSION", 0)),
        (UriTemplateFormat, {"max_level": 2}, "{a,b}", "bound", ("MAX_LEVEL", 3, 2)),
        (UriTemplateFormat, {"max_length": 1}, "ab", "length", ("MAX_LENGTH", 2, 1)),
    ]
    for kind, options, piece, method, why in cases:
        fmt, _, writing = recorded(kind, **options)
        values = _values(kind)
        for given, start in ((piece, 0), (text + piece + text, len(text))):
            end = start + len(piece)
            answered = refused(partial(fmt.read, given, start, end))
            assert answered.method == method, (kind, piece)
            assert answered.handed[0] is given
            assert answered.handed[1:4] == (start, end, fmt)
            assert answered.handed[3] is fmt
            moved = tuple(
                figure + start
                if ((method == "syntax" and n == 1) or (method == "constraint" and n == 1))
                and figure is not None
                else figure
                for n, figure in enumerate(why)
            )
            assert answered.handed[4:] == moved, (kind, piece, answered.handed[4:])
            # Each read of the format refuses alike.
            for read in (
                partial(fmt.read_str, given, start, end),
                partial(fmt.read_value, given, *values, start, end),
            ):
                assert refused(read).handed == answered.handed
            assert fmt.try_read(given, start, end) is None
            assert fmt.try_read_str(given, start, end) is None
            assert fmt.try_read_value(given, *_values(kind), start, end) is None
            assert not fmt.is_valid(given, start, end)
        assert writing.calls == []


def _values(kind: type[Any]) -> tuple[Callable[..., object], ...]:
    def made(*parts: object) -> object:
        return parts

    return (made, made, made) if kind in (HostFormat, HostPortFormat) else (made,)


def test_a_write_refusal_is_handed_text_and_never_the_value() -> None:
    zoned = IPv6Address("fe80::1%eth0")
    # A value that no text of the form spells: handed the format and the reason alone.
    cases: list[tuple[Any, ...]] = [
        (EuiFormat, lambda f: f.write(bytes(5)), "EUI_WIDTH"),
        (EuiFormat, lambda f: f.write_int(2**48), "EUI_WIDTH"),
        (EuiFormat, lambda f: f.write_value(-1), "EUI_WIDTH"),
        (Ipv6AddressFormat, lambda f: f.write(zoned), "SCOPED_ADDRESS"),
        (Ipv6NetworkFormat, lambda f: f.write(IPv6Network("fe80::%a/64")), "SCOPED_ADDRESS"),
        (Ipv4NetworkFormat, lambda f: f.write_value(0, 33), "PREFIX_LENGTH"),
        (Ipv6NetworkFormat, lambda f: f.write_value(0, -1), "PREFIX_LENGTH"),
        (HostFormat, lambda f: f.write(zoned), "SCOPED_ADDRESS"),
    ]
    for fmt, write, reason in cases:
        made, reading, _ = recorded(fmt)
        answered = refused(partial(write, made))
        assert answered.method == "unwritable"
        assert answered.handed == (made, reason)
        assert answered.handed[0] is made
        assert reading.calls == []
    # A value whose text the format refuses: handed that text, and why.
    refusals: list[tuple[Any, ...]] = [
        (
            Ipv4AddressFormat,
            {"within": ["10.0.0.0/8"]},
            lambda f: f.write(IPv4Address("1.2.3.4")),
            ("constraint", "1.2.3.4", "WITHIN"),
        ),
        (
            Ipv6AddressFormat,
            {"excluding": ["::/0"]},
            lambda f: f.write_value(1),
            ("constraint", "::1", "EXCLUDING"),
        ),
        (Ipv4NetworkFormat, {}, lambda f: f.write_value(1, 8), ("host_bits", "0.0.0.1/8", 8)),
        (
            Ipv4NetworkFormat,
            {"max_prefix": 7},
            lambda f: f.write(IPv4Network("10.0.0.0/8")),
            ("bound", "10.0.0.0/8", "MAX_PREFIX", 8, 7),
        ),
        # A value written is refused as the read of the text it would have written, at its index.
        (
            HostNameFormat,
            {"refuse_idn": True},
            lambda f: f.write(HostNameFormat.STANDARD.read("a.xn--bcher-kva")),
            ("syntax", "a.b\u00fccher", "INTERNATIONALIZED_LABEL", 2),
        ),
        (
            HostPortFormat,
            {"refuse_idn": True, "refuse_no_port": True},
            lambda f: f.write(HostPort(HostNameFormat.STANDARD.read("a.XN--BCHER-KVA"))),
            ("syntax", "a.b\u00fccher", "HOST", 2, "INTERNATIONALIZED_LABEL"),
        ),
        (
            HostPortFormat,
            {"refuse_idn": True, "refuse_no_port": True},
            lambda f: f.write(HostPort(IPv6Address("::1"))),
            ("syntax", "[::1]", "MISSING_PORT", 5, None),
        ),
        (
            HostPortFormat,
            {"min_port": 10},
            lambda f: f.write(HostPort(IPv6Address("::1"), 9)),
            ("bound", "[::1]:9", "MIN_PORT", 9, 10),
        ),
        (
            IriFormat,
            {"grammar": "uri"},
            lambda f: f.write(IriFormat.STANDARD.read("a:\u00e9")),
            ("syntax", "a:\u00e9", "NON_ASCII", 2),
        ),
        (
            IriFormat,
            {"schemes": ["b"]},
            lambda f: f.write(IriFormat.STANDARD.read("a:x")),
            ("constraint", "a:x", "SCHEMES", 1),
        ),
        (
            MailboxFormat,
            {},
            lambda f: f.write(MailboxFormat(allow_internationalized=True).read("\u00e9@b")),
            ("syntax", "\u00e9@b", "CHARACTER", 0),
        ),
        (
            UriTemplateFormat,
            {"max_level": 1},
            lambda f: f.write(UriTemplateFormat.STANDARD.read("{+a}")),
            ("bound", "{+a}", "MAX_LEVEL", 2, 1),
        ),
    ]
    for kind, options, write, handed in refusals:
        made, reading, _writing = recorded(kind, **options)
        answered = refused(partial(write, made))
        method, written, *why = handed
        assert answered.method == method
        assert answered.handed == (written, made, *why), answered.handed
        assert type(answered.handed[0]) is str
        assert reading.calls == []
    # A length is handed no text: the format, the constraint, the count and the bound.
    for kind, options, text, handed in (
        (IriFormat, {"max_length": 2}, "a\U0001f600b", ("MAX_LENGTH", 3, 2)),
        (UriTemplateFormat, {"min_length": 4}, "\u00e9", ("MIN_LENGTH", 1, 4)),
        (
            MailboxFormat,
            {"allow_dot_atom_domain": True, "max_length": 3},
            "ab@c",
            ("MAX_LENGTH", 4, 3),
        ),
    ):
        made, _, _ = recorded(kind, **options)
        answered = refused(partial(made.write_str, text))
        assert answered.method == "length"
        assert answered.handed == (made, *handed)
        # The caller's own text, as given, refused for its syntax, is handed that very text.
    text = "a" + "..b"
    made, _, _ = recorded(HostNameFormat)
    answered = refused(lambda: made.write_str(text))
    assert answered.handed[0] is text
    assert answered.handed[1:] == (made, "EMPTY_LABEL", 2)


def test_a_write_answers_the_text_it_reads_back_and_writes_no_text_it_refuses() -> None:
    # The write rule: a value read under wider options is written only where this format reads its
    # text, and its text is what the format reads back to an equal value.
    wide = IriFormat.STANDARD.read("a:\u00e9")
    assert not URI.is_writable(wide)
    assert IriFormat.STANDARD.is_writable(wide)
    named = HostNameFormat.STANDARD.read("\u00fc")
    assert not HostNameFormat(refuse_idn=True).is_writable(named)
    assert not HostPortFormat(refuse_idn=True).is_writable(HostPort(named, 1))
    assert not HostPortFormat(refuse_no_port=True).is_writable(HostPort(named))
    level = UriTemplateFormat.STANDARD.read("{a:1}")
    assert not UriTemplateFormat(max_level=3).is_writable(level)
    long = IriFormat(max_length=20).read("a" * 20)
    assert not IriFormat(max_length=19).is_writable(long)
    assert not IriFormat(min_length=21).is_writable(long)
    cases: list[tuple[Any, ...]] = [
        (Ipv4AddressFormat(within=["10.0.0.0/8"]), IPv4Address("10.1.2.3")),
        (Ipv6AddressFormat.STANDARD, IPv6Address("::ffff:1.2.3.4")),
        (Ipv6AddressFormat.STANDARD, IPv6Address("64:ff9b::1.2.3.4")),
        (Ipv6NetworkFormat(min_prefix=96), IPv6Network("::ffff:0:0/96")),
        (HostFormat.STANDARD, IPv6Address("1:0:0:2::")),
        (HostPortFormat.STANDARD, HostPort(named, 65535)),
    ]
    for fmt, value in cases:
        written = fmt.write(value)
        assert fmt.read(written) == value
    # A write of the caller's text is the text, as given, where the read reads it.
    for fmt, text in (
        (HostNameFormat.STANDARD, "XN--BCHER-KVA"),
        (Ipv6AddressFormat.STANDARD, "0:0::1"),
        (EuiFormat.STANDARD, "aa:bb:cc:dd:ee:ff"),
        (HostPortFormat.STANDARD, "a:0080"),
    ):
        assert fmt.write_str(text) == text
        assert fmt.is_writable_str(text)
    assert not HostPortFormat(max_port=79).is_writable_str("a:0080")
    # The parts of a value function, written: the host bits are no network's.
    assert Ipv4NetworkFormat.STANDARD.write_value(0x0A000000, 8) == "10.0.0.0/8"
    assert not Ipv4NetworkFormat.STANDARD.is_writable_value(0x0A000001, 8)
    assert Ipv6NetworkFormat.STANDARD.write_value(1, 128) == "::1/128"
    assert Ipv6AddressFormat.STANDARD.write_value(0xFFFF_0102_0304) == "::ffff:1.2.3.4"
    with pytest.raises(library.NetworkConstraintError) as raised:
        Ipv4NetworkFormat.STANDARD.write_value(1, 8)
    assert raised.value.constraint == "ZERO_HOST_BITS"


@pytest.mark.parametrize(
    "call",
    [
        lambda: LOOSE.Ipv4AddressFormat.STANDARD.write("1.2.3.4"),
        lambda: LOOSE.Ipv4AddressFormat.STANDARD.write(IPv6Address("::1")),
        lambda: LOOSE.Ipv6AddressFormat.STANDARD.is_writable(IPv4Address("1.2.3.4")),
        lambda: LOOSE.Ipv4AddressFormat.STANDARD.write_value(True),
        lambda: LOOSE.Ipv4AddressFormat.STANDARD.write_value(1.0),
        lambda: LOOSE.Ipv4NetworkFormat.STANDARD.write(IPv6Network("::/0")),
        lambda: LOOSE.Ipv4NetworkFormat.STANDARD.write_value(0, None),
        lambda: LOOSE.HostNameFormat.STANDARD.write("a"),
        lambda: LOOSE.HostFormat.STANDARD.write("a"),
        lambda: LOOSE.HostPortFormat.STANDARD.write("a:1"),
        lambda: LOOSE.MailboxFormat.STANDARD.write("a@b"),
        lambda: LOOSE.IriFormat.STANDARD.write("a"),
        lambda: LOOSE.UriTemplateFormat.STANDARD.is_writable("a"),
        lambda: LOOSE.IriFormat.STANDARD.write_str(b"a"),
        lambda: LOOSE.IriFormat.STANDARD.is_writable_str(None),
    ],
)
def test_a_write_of_the_wrong_type_is_a_type_error(call: Callable[[], object]) -> None:
    with pytest.raises(TypeError):
        call()


def test_bits_outside_the_family_are_a_value_error_and_no_refusal() -> None:
    fmt, _, writing = recorded(Ipv4AddressFormat)
    for bits in (-1, 2**32):
        with pytest.raises(ValueError, match="outside 0 to 2"):
            fmt.write_value(bits)
        with pytest.raises(ValueError, match="outside 0 to 2"):
            fmt.is_writable_value(bits)
    with pytest.raises(ValueError, match="outside 0 to 2"):
        Ipv6NetworkFormat.STANDARD.write_value(2**128, 0)
    assert writing.calls == []
    with pytest.raises(InternetTextError):
        Ipv4NetworkFormat.STANDARD.write_value(0, 33)
    assert not Ipv4NetworkFormat.STANDARD.is_writable_value(0, 33)


# The quiet reads.


@contextmanager
def no_exception_in_the_library() -> Iterator[list[str]]:
    """
    Counts each exception raised in any frame, caught or not: the library's, those of
    ltr8-unicode-units and of the host's modules, such as ``contextlib``, that a read might call.
    """
    raised: list[str] = []
    monitoring = sys.monitoring
    tool = monitoring.DEBUGGER_ID
    monitoring.use_tool_id(tool, "test")

    def on_raise(code: Any, offset: int, exception: BaseException) -> None:
        raised.append(f"{code.co_filename}:{code.co_name}: {exception!r}")

    monitoring.register_callback(tool, monitoring.events.RAISE, on_raise)
    monitoring.set_events(tool, monitoring.events.RAISE)
    try:
        yield raised
    finally:
        monitoring.set_events(tool, 0)
        monitoring.register_callback(tool, monitoring.events.RAISE, None)
        monitoring.free_tool_id(tool)


QUIET_TEXTS = [
    "",
    "1.2.3",
    "1.2.3.4",
    "::g",
    "10.0.0.1/8",
    "10.0.0.0/33",
    "a..b",
    "xn--a",
    "\u212a",
    "[::1",
    "a:99999",
    "a@",
    "a b",
    "http://[::1/",
    "{a",
    "{+a}",
    "a" * 9000,
    "\ud800",
    "\u00fc." * 200,
    "\u05d0.\u05d1",
    "b.1a.\u05d0",
    "\u30fb\u30a2",
    "\u0628\u0660\u06f0",
    "1.2.3.4.5",
    "::1.2.3.x",
    "a\u200d",
    "a#b",
    "a:",
    "XN--a.b",
]


# Octets that are no UTF-8 in each way, and the UTF-8 of each text above that has one.
QUIET_OCTETS = [
    b"\xff",
    b"a\xe2\x82",
    b"\xed\xa0\x80.b",
    b"\xc0\xaf@b",
    b"1.2.3.\x80",
    b"[::1\xf4\x90\x80\x80]",
    b"a" * 9000 + b"\xbf",
    b"http://h/\xf0\x9f\x98",
    # The octets' own U+FFFD beside ill-formed ones.
    b"\xef\xbf\xbd\xff",
    b"a\xef\xbf\xbd.\xe2\x82b",
    b"1.2.3.4/\xef\xbf\xbd\xed\xa0\x80",
    b"\xef\xbf\xbd" + b"\xff" * 300,
    *(text.encode() for text in QUIET_TEXTS if "\ud800" not in text),
]


def test_a_quiet_read_and_the_checks_call_no_refusal_and_make_no_exception() -> None:
    made = [
        recorded(kind, **options)
        for kind, options in (
            (EuiFormat, {}),
            (Ipv4AddressFormat, {"within": ["10.0.0.0/8"]}),
            (Ipv6AddressFormat, {}),
            (Ipv4NetworkFormat, {"max_prefix": 4}),
            (Ipv6NetworkFormat, {}),
            (HostNameFormat, {"refuse_idn": True}),
            (HostFormat, {}),
            (HostPortFormat, {"min_port": 100}),
            (HostPortFormat, {"refuse_idn": True, "refuse_no_port": True}),
            (MailboxFormat, {"allow_dot_atom_domain": True, "max_length": 5}),
            (IriFormat, {"schemes": ["x"], "max_length": 8}),
            (IriFormat, {"grammar": "uri"}),
            (IriFormat, {"refuse_relative": True, "refuse_fragment": True}),
            (UriTemplateFormat, {"max_level": 1}),
        )
    ]
    with no_exception_in_the_library() as raised:
        for fmt, _, _ in made:
            for text in QUIET_TEXTS:
                fmt.try_read(text)
                fmt.try_read_str(text)
                fmt.is_valid(text)
                fmt.is_writable_str(text)
                fmt.try_read(text, 1, 3)
            if isinstance(fmt, UriTemplateFormat):
                continue
            for octets in QUIET_OCTETS:
                for given in (octets, bytearray(octets), memoryview(octets)):
                    fmt.try_read(given)
                    fmt.try_read_str(given)
                    fmt.is_valid(given)
                    fmt.try_read(given, 1, 5)
        for text in [*QUIET_TEXTS, "10.0.0.1/8", "::1/129", "bcher-kva", "a" * 300, "99999999b"]:
            library.try_parse_ipv4_network(text)
            library.is_ipv6_network(text)
            library.try_decode_punycode(text)
        for octets in QUIET_OCTETS:
            library.try_parse_ipv4_network(octets)
            library.is_ipv6_network(bytearray(octets))
    assert raised == []
    for _, reading, writing in made:
        assert reading.calls == writing.calls == []


# What a format is.


class Refusing:
    """A refusal of the caller's that pickles, and is equal to every other of its class."""

    def __eq__(self, other: object) -> bool:
        return type(other) is Refusing

    def __hash__(self) -> int:
        return 0

    def __repr__(self) -> str:
        return "Refusing()"

    def syntax(self, *handed: object) -> Exception:
        return ValueError("syntax")

    def length(self, *handed: object) -> Exception:
        return ValueError("length")

    def bound(self, *handed: object) -> Exception:
        return ValueError("bound")


def test_a_format_holds_its_refusals_and_compares_and_pickles_by_them() -> None:
    reading = Recorder(IriFormat, "ReadRefusal")
    fmt = IriFormat(max_length=9, read_refusal=reading)
    assert fmt == IriFormat(max_length=9, read_refusal=reading)
    assert fmt != IriFormat(max_length=9)
    assert fmt != IriFormat(max_length=9, read_refusal=Recorder(IriFormat, "ReadRefusal"))
    assert repr(fmt) == f"IriFormat(max_length=9, read_refusal={reading!r})"
    # A refusal of the caller's that pickles is held by the pickle of each of the two kinds.
    choices: list[dict[str, Any]] = [{"read_refusal": Refusing()}, {"write_refusal": Refusing()}]
    for given in choices:
        named = UriTemplateFormat(max_level=2, **given)
        ((key, value),) = given.items()
        assert repr(named) == f"UriTemplateFormat(max_level=2, {key}={value!r})"
        again = pickle.loads(pickle.dumps(named))
        assert again == named
        assert getattr(again, f"_{key}") == value
        assert again != UriTemplateFormat(max_level=2)
    for kind in FORMATS:
        assert kind() == kind.STANDARD
        assert repr(kind.STANDARD) == f"{kind.__name__}()"
        with pytest.raises(AttributeError):
            kind.STANDARD._read_refusal = reading
        default = pickle.loads(pickle.dumps(kind.DEFAULT_READ_REFUSAL))
        assert default is kind.DEFAULT_READ_REFUSAL
        with pytest.raises(AttributeError):
            kind.DEFAULT_READ_REFUSAL._owner = "x"


def test_the_protocols_name_what_the_formats_hand_and_the_library_holds_them() -> None:
    for kind in FORMATS:
        for protocol, default in (
            (kind.ReadRefusal, kind.DEFAULT_READ_REFUSAL),
            (kind.WriteRefusal, kind.DEFAULT_WRITE_REFUSAL),
        ):
            methods = [name for name in vars(protocol) if not name.startswith("_")]
            assert methods, kind
            for name in methods:
                hints = typing.get_type_hints(getattr(protocol, name))
                assert hints["return"] is Exception
                assert "fmt" in hints
                assert hints["fmt"] is kind
                # The library's refusal takes what the protocol hands, by position.
                wanted = len(inspect.signature(getattr(protocol, name)).parameters) - 1
                parameters = inspect.signature(getattr(default, name)).parameters.values()
                positional = [p for p in parameters if p.kind is p.POSITIONAL_ONLY]
                varying = any(p.kind is p.VAR_POSITIONAL for p in parameters)
                assert len(positional) == wanted or (varying and len(positional) <= wanted), (
                    kind,
                    name,
                )
            # A refusal that lacks one method makes no format.
            for missing in methods:

                class Lacking:
                    pass

                lacking = Lacking()
                for name in methods:
                    if name != missing:
                        setattr(lacking, name, getattr(default, name))
                which = "read_refusal" if protocol is kind.ReadRefusal else "write_refusal"
                with pytest.raises(TypeError, match=f"{which} has no method {missing}"):
                    kind(**{which: lacking})


def test_a_refused_read_by_the_library_is_raised_outside_any_except() -> None:
    for call in (
        lambda: Ipv4AddressFormat.STANDARD.read("1.2.3"),
        lambda: HostPortFormat.STANDARD.read("a..b:80"),
        lambda: HostPortFormat.STANDARD.write_str("a..b:80"),
        lambda: IriFormat(max_length=1).read("ab"),
        lambda: EuiFormat.STANDARD.write(b""),
    ):
        with pytest.raises(ValueError, match=r"\w") as raised:
            call()
        assert raised.value.__context__ is None


def test_each_read_takes_pos_and_endpos_by_name_and_the_text_by_position() -> None:
    fmt = Ipv4AddressFormat.STANDARD
    assert fmt.read("x1.2.3.4y", pos=1, endpos=8) == IPv4Address("1.2.3.4")
    assert fmt.read_value("x1.2.3.4y", int, pos=1, endpos=8) == 0x01020304
    assert fmt.read_str("x1.2.3.4y", endpos=8, pos=1) == "1.2.3.4"
    with pytest.raises(TypeError):
        fmt.read(text="1.2.3.4")  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        fmt.write(address=IPv4Address("1.2.3.4"))  # type: ignore[call-arg]
    assert HostName is not None
    assert Mailbox is not None
