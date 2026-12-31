"""
Every refusal's message, compared whole: its sentence, with the index it names. The texts are those
of the suite, read as a range of a larger text that starts past 0, so that the index is counted from
the whole text's start. No message quotes a character of the text: ``test_refusals.py`` holds that.
"""

import ast
import re
from collections.abc import Callable
from ipaddress import IPv6Address, ip_network
from pathlib import Path
from typing import Any, get_args

import pytest

import ltr8.internet as library
from ltr8.internet import (
    EuiFormat,
    HostNameFormat,
    HostPort,
    HostPortFormat,
    InternetConstraintError,
    InternetSyntaxError,
    InternetTextError,
    Ipv4AddressFormat,
    Ipv4NetworkFormat,
    Ipv6AddressFormat,
    Ipv6NetworkFormat,
    IriFormat,
    MailboxFormat,
    UriTemplateExpansionError,
    UriTemplateFormat,
)
from ltr8.internet._errors import Constraint, InternetTextReason
from tests import LONE
from tests.hub.suite import ABSENT, open_hub
from tests.hub_adapter import ADAPTER

URI = IriFormat(grammar="uri")

MESSAGES = {
    (
        "eui48",
        "SEPARATOR",
    ): "the character at index {} is not the separator that the form has there",
    (
        "eui64",
        "SEPARATOR",
    ): "the character at index {} is not the separator that the form has there",
    (
        "host-name",
        "CHARACTER_NOT_PERMITTED",
    ): "the character at index {} is not permitted in a label",
    ("host-name", "TRAILING_DOT"): "the dot at index {} ends the name",
    (
        "host-name",
        "PERCENT_ENCODED",
    ): "the percent sign at index {} begins an encoding, which no name holds",
    (
        "host-name",
        "LAST_LABEL_DIGIT",
    ): "the last label, which begins at index {}, begins with a decimal digit",
    ("host-port", "HOST"): "the host is refused, as index {} shows",
    ("host-port", "PORT_RANGE"): "the port that begins at index {} is above 65535",
    ("host", "ZONE_IDENTIFIER"): "the percent sign at index {} begins a zone identifier",
    (
        "host",
        "PERCENT_ENCODED",
    ): "the percent sign at index {} begins an encoding, which no name holds",
    (
        "uri-reference",
        "NON_ASCII",
    ): "the character at index {} is beyond ASCII, and the reference is a URI",
    ("uri-reference", "CHARACTER"): "the character at index {} cannot stand in its component",
    ("iri-reference", "NOT_UCSCHAR"): "the character at index {} is no ucschar and no iprivate",
    ("iri-reference", "CHARACTER"): "the character at index {} cannot stand in its component",
    ("uri-template", "NOT_UCSCHAR"): "the character at index {} is no ucschar and no iprivate",
    ("uri-template", "LITERAL"): "the character at index {} cannot stand outside an expression",
    ("mailbox", "DOMAIN"): "the domain is no host name, as index {} shows",
    ("mailbox", "CHARACTER"): "the character at index {} cannot stand there",
    ("cidr6", "ADDRESS"): "the address of the network is refused at index {}",
    (
        "cidr4",
        "PREFIX_ABOVE_WIDTH",
    ): "the prefix length that begins at index {} is above the address's width",
    (
        "cidr6",
        "PREFIX_ABOVE_WIDTH",
    ): "the prefix length that begins at index {} is above the address's width",
    (
        "cidr4",
        "PREFIX_LENGTH",
    ): "the prefix length is empty, has a leading zero or is no number, at index {}",
    ("cidr4", "SLASH"): "the network has no slash, or more than one, as index {} shows",
    ("cidr4", "ADDRESS"): "the address of the network is refused at index {}",
    (
        "cidr6",
        "PREFIX_LENGTH",
    ): "the prefix length is empty, has a leading zero or is no number, at index {}",
    ("cidr6", "SLASH"): "the network has no slash, or more than one, as index {} shows",
    ("eui48", "LENGTH"): "the text is shorter or longer than the form, as index {} shows",
    ("eui48", "DIGIT"): "the character at index {} is no hexadecimal digit",
    ("eui64", "LENGTH"): "the text is shorter or longer than the form, as index {} shows",
    ("eui64", "DIGIT"): "the character at index {} is no hexadecimal digit",
    ("host-name", "NOT_NFC"): "the label at index {} is not in normalization form C",
    ("host-name", "LEADING_COMBINING_MARK"): "the label at index {} begins with a combining mark",
    (
        "host-name",
        "RESERVED_HYPHENS",
    ): "the hyphens at index {} are in the third and fourth places of a label",
    ("host-name", "LABEL_HYPHEN"): "the hyphen at index {} begins or ends a label",
    (
        "host-name",
        "BIDI_RULE",
    ): "the label at index {} breaks the Bidi rule of a name that reads right to left",
    ("host-name", "NOT_AN_A_LABEL"): "the label at index {} begins xn-- and is no A-label",
    ("host-name", "LABEL_TOO_LONG"): "the label at index {} is longer than 63 octets as an A-label",
    ("host-name", "LABEL_CHARACTER"): "the character at index {} is no letter, digit or hyphen",
    ("host", "LABEL_TOO_LONG"): "the label at index {} is longer than 63 octets as an A-label",
    ("host-name", "NAME_TOO_LONG"): "the name is longer than 253 octets as A-labels",
    ("host-name", "EMPTY_LABEL"): "the label at index {} is empty",
    ("host-name", "EMPTY"): "the text is empty",
    ("ipv4", "UNEXPECTED_CHARACTER"): "the character at index {} cannot stand there",
    ("ipv6", "UNEXPECTED_CHARACTER"): "the character at index {} cannot stand there",
    (
        "host",
        "LAST_LABEL_DIGIT",
    ): "the last label, which begins at index {}, begins with a decimal digit",
    ("host", "CHARACTER_NOT_PERMITTED"): "the character at index {} is not permitted in a label",
    ("host-port", "PORT"): "the character at index {} is no digit of the port",
    (
        "iri-reference",
        "COLON_IN_FIRST_SEGMENT",
    ): "the colon at index {} is in the first segment of a relative path",
    ("iri-reference", "PORT"): "the character at index {} is no digit of the port",
    (
        "iri-reference",
        "PERCENT_ENCODING",
    ): "the percent sign at index {} is not followed by two hexadecimal digits",
    (
        "uri-template",
        "PERCENT_ENCODING",
    ): "the percent sign at index {} is not followed by two hexadecimal digits",
    (
        "uri-template",
        "VARIABLE_NAME",
    ): "the name that the character at index {} belongs to is not a name",
    (
        "uri-template",
        "MODIFIER",
    ): "the modifier that the character at index {} belongs to is not one",
    ("punycode", "DIGIT"): "the character at index {} is no digit of base 36",
    ("uri-reference", "PORT"): "the character at index {} is no digit of the port",
    (
        "uri-reference",
        "PERCENT_ENCODING",
    ): "the percent sign at index {} is not followed by two hexadecimal digits",
    ("ipv4", "UNEXPECTED_END"): "the text ends at index {}, and the address goes on",
    ("host", "NOT_IPV4"): "the text is no IPv4 address, as index {} shows",
    ("ipv4", "OCTET_ABOVE_255"): "the decimal octet is above 255, at index {}",
    ("ipv4", "LEADING_ZERO"): "the decimal octet that begins before index {} has a leading zero",
    ("ipv4", "OCTET_COUNT"): "the point at index {} follows the fourth decimal octet",
    ("host", "LABEL_CHARACTER"): "the character at index {} is no letter, digit or hyphen",
    (
        "uri-reference",
        "COLON_IN_FIRST_SEGMENT",
    ): "the colon at index {} is in the first segment of a relative path",
    ("host", "NOT_NFC"): "the label at index {} is not in normalization form C",
    ("host", "LABEL_HYPHEN"): "the hyphen at index {} begins or ends a label",
    (
        "host",
        "RESERVED_HYPHENS",
    ): "the hyphens at index {} are in the third and fourth places of a label",
    ("host-port", "UNCLOSED_IP_LITERAL"): "the bracket at index {} is never closed",
    ("host-port", "AFTER_IP_LITERAL"): "the character at index {} follows the closing bracket",
    (
        "host-port",
        "UNBRACKETED_IPV6",
    ): "the colon at index {} is the second, and the address has no brackets",
    ("host-port", "HOST_TOO_LONG"): "the host is longer than 253 octets as A-labels",
    ("host", "EMPTY"): "the text is empty",
    ("host", "NOT_IPV6"): "the text is no IPv6 address, as index {} shows",
    ("host", "TRAILING_DOT"): "the dot at index {} ends the name",
    ("host", "EMPTY_LABEL"): "the label at index {} is empty",
    ("ipv6", "UNEXPECTED_END"): "the text ends at index {}, and the address goes on",
    ("ipv6", "GROUP_COUNT"): "the part at index {} has no room left in the address",
    ("ipv6", "SECOND_COMPRESSION"): "the compression at index {} is the second",
    ("ipv6", "GROUP_TOO_LONG"): "the group has a fifth hexadecimal digit at index {}",
    ("ipv6", "OCTET_COUNT"): "the point at index {} follows the fourth decimal octet",
    ("ipv6", "LEADING_ZERO"): "the decimal octet that begins before index {} has a leading zero",
    ("ipv6", "OCTET_ABOVE_255"): "the decimal octet is above 255, at index {}",
    (
        "iri-reference",
        "PRIVATE_USE",
    ): "the private use character at index {} stands outside the query",
    ("mailbox", "SECOND_AT"): "the at sign at index {} is the second",
    ("mailbox", "MISSING_AT"): "the text has no at sign, and ends at index {}",
    ("mailbox", "EMPTY_LOCAL_PART"): "the local part is empty",
    ("mailbox", "EMPTY_DOMAIN"): "the domain is empty, and the text ends at index {}",
    ("mailbox", "EMPTY_ATOM"): "an atom is empty at index {}",
    ("mailbox", "LOCAL_PART_TOO_LONG"): "the local part is longer than 64 octets",
    ("mailbox", "DOMAIN_TOO_LONG"): "the domain is longer than 253 octets as A-labels",
    ("punycode", "TRUNCATED"): "the text ends at index {}, inside an integer",
    ("punycode", "NOT_BASIC"): "the character at index {} is beyond ASCII before the last hyphen",
    ("punycode", "OVERFLOW"): "the integer that begins at index {} is past 2^31 - 1",
    ("punycode", "CODE_POINT"): "the integer that begins at index {} gives no code point",
    ("uri-reference", "UNCLOSED_IP_LITERAL"): "the bracket at index {} is never closed",
    ("uri-reference", "IPV6_ADDRESS"): "the literal at index {} is no IPv6 address",
    ("uri-reference", "AFTER_IP_LITERAL"): "the character at index {} follows the closing bracket",
    ("uri-reference", "IP_FUTURE"): "the literal at index {} is no IPvFuture",
    ("iri-reference", "UNCLOSED_IP_LITERAL"): "the bracket at index {} is never closed",
    ("iri-reference", "IPV6_ADDRESS"): "the literal at index {} is no IPv6 address",
    ("iri-reference", "AFTER_IP_LITERAL"): "the character at index {} follows the closing bracket",
    ("iri-reference", "IP_FUTURE"): "the literal at index {} is no IPvFuture",
    ("uri-template", "UNCLOSED_EXPRESSION"): "the brace at index {} is never closed",
    (
        "uri-template",
        "RESERVED_OPERATOR",
    ): "the character at index {} is an operator that is reserved",
}


def _refusal(read: Callable[..., object], text: str, pos: int, endpos: int) -> Exception:
    with pytest.raises(InternetSyntaxError) as raised:
        read(text, pos, endpos)
    return raised.value


# A case's text is read as a range of a larger one, whose characters on either side would change
# the answer if they were read, and whose length in UTF-8 is not its length.
_BEFORE = '\u00e9/*;a="'
_AFTER = f'";b=\U0001f600{LONE}/'


def test_every_message_is_compared_whole() -> None:
    seen: set[tuple[str, str]] = set()
    for case in open_hub(ADAPTER).cases:
        reason = (case.refused or {}).get("reason")
        key = (case.format, str(reason))
        if (
            reason is None
            or case.value is not ABSENT
            or case.input is None
            or case.options
            or key not in MESSAGES
            or key in seen
        ):
            continue
        adapted = ADAPTER.formats[case.format]
        # The first read of each format is the one that raises.
        read = getattr(adapted.make(None, None), adapted.reads[0].name)
        start = len(_BEFORE)
        error = _refusal(read, _BEFORE + case.input + _AFTER, start, start + len(case.input))
        seen.add(key)
        index = getattr(error, "index", None)
        expected = MESSAGES[key].format(index) if "{}" in MESSAGES[key] else MESSAGES[key]
        assert str(error) == expected, case.id
        assert error.args == (expected, reason, index), case.id
    assert seen == set(MESSAGES)


def _constraint(call: Callable[[], object]) -> InternetConstraintError:
    with pytest.raises(InternetConstraintError) as raised:
        call()
    return raised.value


# Each of the 11 constraints, the text that makes it, and its message whole. The sentences state
# what is true of the text: an option that bounds a port is broken by a port past it.
CONSTRAINTS: dict[str, tuple[Callable[[], object], str]] = {
    "ZERO_HOST_BITS": (
        lambda: Ipv4NetworkFormat().read("10.0.0.1/8"),
        "the network has a bit set past its prefix",
    ),
    "MIN_PREFIX": (
        lambda: Ipv4NetworkFormat(min_prefix=8).read("0.0.0.0/4"),
        "the prefix length is below min_prefix",
    ),
    "MAX_PREFIX": (
        lambda: Ipv4NetworkFormat(max_prefix=8).read("10.0.0.0/9"),
        "the prefix length is above max_prefix",
    ),
    "WITHIN": (
        lambda: Ipv4AddressFormat(within=["10.0.0.0/8"]).read("11.0.0.1"),
        "the value is inside none of the networks of within",
    ),
    "EXCLUDING": (
        lambda: Ipv4AddressFormat(excluding=["10.0.0.0/8"]).read("10.0.0.1"),
        "the value is inside a network of excluding",
    ),
    "MIN_LENGTH": (
        lambda: IriFormat(grammar="uri", min_length=5).read("a:b"),
        "the text is shorter than min_length, 5 code points",
    ),
    "MAX_LENGTH": (
        lambda: IriFormat(grammar="uri", max_length=2).read("a:b"),
        "the text is longer than max_length, 2 code points",
    ),
    "SCHEMES": (
        lambda: IriFormat(grammar="uri", schemes=["x"]).read("a:b"),
        "the scheme is none of the schemes",
    ),
    "MAX_LEVEL": (
        lambda: UriTemplateFormat(max_level=1).read("{+a}"),
        "the template is of a level above max_level",
    ),
    "MIN_PORT": (
        lambda: HostPortFormat(min_port=10).read("a:5"),
        "the port is below min_port",
    ),
    "MAX_PORT": (
        lambda: HostPortFormat(max_port=10).read("a:50"),
        "the port is above max_port",
    ),
}


@pytest.mark.parametrize("name", sorted(CONSTRAINTS))
def test_every_constraint_message_is_compared_whole(name: str) -> None:
    call, message = CONSTRAINTS[name]
    error = _constraint(call)
    assert error.constraint == name
    assert str(error) == message
    # A length carries its figure and the count; a port, a prefix and a level the option's figure
    # alone; a set and the host bits no figure. Only a format that holds a length has a count.
    bound = BOUNDS[name]
    if name in ("MIN_LENGTH", "MAX_LENGTH"):
        count = error.count  # type: ignore[attr-defined]
        assert error.args == (message, name, bound, count)
        assert count < bound if name == "MIN_LENGTH" else count > bound
    elif hasattr(error, "count"):
        assert error.args == (message, name, bound, None)
        assert error.count is None
    else:
        assert error.args == (message, name, bound)
    assert error.bound == bound  # type: ignore[attr-defined]


# The figure each refusal of CONSTRAINTS carries as its bound: the option's, never the text's.
BOUNDS: dict[str, int | None] = {
    "ZERO_HOST_BITS": None,
    "MIN_PREFIX": 8,
    "MAX_PREFIX": 8,
    "WITHIN": None,
    "EXCLUDING": None,
    "MIN_LENGTH": 5,
    "MAX_LENGTH": 2,
    "SCHEMES": None,
    "MAX_LEVEL": 1,
    "MIN_PORT": 10,
    "MAX_PORT": 10,
}


# The reasons of the four options that narrow a read, which no case of no option gives: each read
# as a range past 0, so that the index is counted from the whole text's start. A write of a value
# is refused as the read of its text, at that read's index, which
# test_a_write_of_a_value_is_refused_as_the_read_of_its_text holds.
OPTION_REASONS: list[tuple[Callable[..., object], str, str, int | None, str]] = [
    (
        HostNameFormat(refuse_idn=True).read,
        "a.XN--bcher-kva",
        "INTERNATIONALIZED_LABEL",
        2,
        "the label at index {} is internationalized, which the format refuses",
    ),
    (
        HostPortFormat(refuse_idn=True).read,
        "\u00fc:1",
        "HOST",
        0,
        "the host is refused, as index {} shows",
    ),
    (
        HostPortFormat(refuse_no_port=True).read,
        "a.b:",
        "MISSING_PORT",
        4,
        "the text ends at index {} with no port, which the format refuses",
    ),
    (
        IriFormat(refuse_relative=True).read,
        "//a",
        "MISSING_SCHEME",
        0,
        "the reference has no scheme, which the format refuses",
    ),
    (
        IriFormat(grammar="uri", refuse_fragment=True).read,
        "a:b#c",
        "FRAGMENT",
        3,
        "the number sign at index {} begins a fragment, which the format refuses",
    ),
]


@pytest.mark.parametrize(("read", "text", "reason", "at", "message"), OPTION_REASONS)
def test_each_option_that_narrows_a_read_has_its_message_whole(
    read: Callable[..., object], text: str, reason: str, at: int, message: str
) -> None:
    start = len(_BEFORE)
    error = _refusal(read, _BEFORE + text + _AFTER, start, start + len(text))
    index = at + start if reason != "MISSING_SCHEME" else start
    expected = message.format(index) if "{}" in message else message
    assert (error.reason, error.index) == (reason, index)  # type: ignore[attr-defined]
    assert str(error) == expected
    assert error.args == (expected, reason, index)


class _Handed:
    """A write refusal of a caller's own, which records what its ``syntax`` is handed."""

    def __init__(self) -> None:
        self.handed: tuple[object, ...] = ()

    def syntax(
        self, text: str, fmt: object, reason: str, index: int | None, /, *host: str | None
    ) -> Exception:
        # A host and port's is handed the host's reason as well, which another test holds.
        self.handed = (text, reason, index)
        return LookupError()

    def bound(self, *handed: object) -> Exception:
        raise AssertionError("no bound is refused here")


def _parts(error: BaseException) -> tuple[object, ...]:
    cause = error.__cause__
    inner = None if cause is None else (type(cause), cause.args, cause.__cause__)
    return (type(error), error.args, inner)


# Each write of a value that a narrowing option refuses, with the text it would have written, the
# reason, the index and the character there, where the index names one.
_WRITES: list[tuple[Any, Callable[..., Any], object, str, str, int, str]] = [
    (
        HostNameFormat,
        HostNameFormat.STANDARD.read,
        "A.XN--BCHER-KVA",
        "a.b\u00fccher",
        "INTERNATIONALIZED_LABEL",
        2,
        "b",
    ),
    (
        HostNameFormat,
        HostNameFormat.STANDARD.read,
        "\u00e9.a.xn--bcher-kva",
        "\u00e9.a.b\u00fccher",
        "INTERNATIONALIZED_LABEL",
        0,
        "\u00e9",
    ),
    (
        HostPortFormat,
        HostPortFormat.STANDARD.read,
        "a.xn--bcher-kva:80",
        "a.b\u00fccher:80",
        "HOST",
        2,
        "b",
    ),
    (
        HostPortFormat,
        HostPortFormat.STANDARD.read,
        "[::1]",
        "[::1]",
        "MISSING_PORT",
        5,
        "",
    ),
    (
        HostPortFormat,
        lambda text: HostPort(HostNameFormat.STANDARD.read(text)),
        "ab.XN--BCHER-KVA",
        "ab.b\u00fccher",
        "HOST",
        3,
        "b",
    ),
    (
        HostPortFormat,
        lambda text: HostPort(HostNameFormat.STANDARD.read(text)),
        "example",
        "example",
        "MISSING_PORT",
        7,
        "",
    ),
]


@pytest.mark.parametrize(("kind", "make", "given", "written", "reason", "at", "there"), _WRITES)
def test_a_write_of_a_value_is_refused_as_the_read_of_its_text(
    kind: Any,
    make: Callable[..., Any],
    given: object,
    written: str,
    reason: str,
    at: int,
    there: str,
) -> None:
    options = {"refuse_idn": True} if reason != "MISSING_PORT" else {"refuse_no_port": True}
    fmt = kind(**options)
    value = make(given)
    with pytest.raises(InternetSyntaxError) as read:
        fmt.read(written)
    with pytest.raises(InternetSyntaxError) as write:
        fmt.write(value)
    # The reason, the index, the message and the cause, with its own index, are the read's.
    assert _parts(write.value) == _parts(read.value)
    assert (write.value.reason, write.value.index) == (reason, at)
    assert str(write.value) == str(read.value)
    assert write.value.__context__ is None
    if reason == "HOST":
        cause = write.value.__cause__
        assert type(cause) is library.HostSyntaxError
        assert (cause.reason, cause.index) == ("INTERNATIONALIZED_LABEL", at)
    else:
        assert write.value.__cause__ is None
    # A caller's write refusal is handed the text that would have been written and the index into
    # it: the character there is the one refused, or none where the text ends.
    handed = _Handed()
    with pytest.raises(LookupError):
        kind(**options, write_refusal=handed).write(value)
    assert handed.handed == (written, reason, at)
    assert written[at : at + 1] == there
    # The write of that text as given is refused the same.
    with pytest.raises(InternetSyntaxError) as given_str:
        fmt.write_str(written)
    assert _parts(given_str.value) == _parts(read.value)
    # The format without the option writes the value.
    assert kind.STANDARD.write(value) == written


def test_every_constraint_is_covered() -> None:
    assert len(CONSTRAINTS) == 11
    assert set(CONSTRAINTS) == set(get_args(Constraint))


def test_an_expansion_refusal_says_what_the_variable_holds_and_where() -> None:
    plain = UriTemplateFormat.STANDARD.read("{a:3}")
    with pytest.raises(UriTemplateExpansionError) as prefix:
        plain.expand({"a": ["x"]})
    assert str(prefix.value) == (
        "the variable at index 1 of the template is a list or a map with a prefix"
    )
    assert (prefix.value.reason, prefix.value.index) == ("PREFIX_OF_COMPOSITE", 1)
    with pytest.raises(UriTemplateExpansionError) as lone:
        plain.expand({"a": chr(0xD800)})
    assert str(lone.value) == "the variable at index 1 of the template holds a lone surrogate"
    assert (lone.value.reason, lone.value.index) == ("NOT_UNICODE", 1)
    assert lone.value.args == (str(lone.value), "NOT_UNICODE", 1)


def test_an_expansion_index_is_the_variables_after_its_operator() -> None:
    template = UriTemplateFormat.STANDARD.read("x{+a:3}{?b,c:2}")
    with pytest.raises(UriTemplateExpansionError) as first:
        template.expand({"a": ["x"]})
    assert first.value.index == 3
    with pytest.raises(UriTemplateExpansionError) as second:
        template.expand({"a": "x", "b": "1", "c": ["x"]})
    assert second.value.index == 11


OPTION_MESSAGES: dict[str, tuple[Callable[[], object], type[Exception], str]] = {
    "min below 0": (lambda: IriFormat(min_length=-1), ValueError, "min_length is below 0"),
    "max below the floor": (
        lambda: MailboxFormat(allow_dot_atom_domain=True, max_length=0),
        ValueError,
        "max_length is below 1",
    ),
    "max above the bound": (
        lambda: IriFormat(max_length=65537),
        ValueError,
        "max_length is above 65536, the upper bound",
    ),
    "min above max": (
        lambda: IriFormat(min_length=5, max_length=2),
        ValueError,
        "min_length is above max_length, set or by default",
    ),
    "length without dot atoms": (
        lambda: MailboxFormat(max_length=5),
        ValueError,
        "min_length and max_length are options of allow_dot_atom_domain",
    ),
    "empty within": (
        lambda: Ipv4AddressFormat(within=[]),
        ValueError,
        "within is empty, and admits nothing",
    ),
    "a text that is no network": (
        lambda: Ipv4AddressFormat(within=["x"]),
        ValueError,
        "within holds a text that is no network of the family",
    ),
    "a network of the other family": (
        lambda: Ipv4AddressFormat(within=[ip_network("::/0")]),
        ValueError,
        "within holds a network of the other family",
    ),
    "a length that is no int": (
        lambda: IriFormat(min_length="1"),  # type: ignore[arg-type]
        TypeError,
        "min_length must be an int, not str",
    ),
    "a flag that is no bool": (
        lambda: IriFormat(refuse_relative=1),  # type: ignore[arg-type]
        TypeError,
        "refuse_relative must be a bool, not int",
    ),
    "a scheme that is no str": (
        lambda: IriFormat(schemes=[1]),  # type: ignore[list-item]
        TypeError,
        "schemes holds a int, and no str",
    ),
    "one scheme as a str": (
        lambda: IriFormat(schemes="a"),
        TypeError,
        "schemes must be an iterable of str, not str",
    ),
    "min port above max port": (
        lambda: HostPortFormat(min_port=5, max_port=2),
        ValueError,
        "min_port is above max_port",
    ),
    "port above 65535": (
        lambda: HostPortFormat(min_port=70000),
        ValueError,
        "min_port is outside 0 to 65535",
    ),
    "a port of a value": (
        lambda: HostPort(HostNameFormat.STANDARD.read("a"), 70000),
        ValueError,
        "port is outside 0 to 65535",
    ),
    "min prefix above max prefix": (
        lambda: Ipv4NetworkFormat(min_prefix=8, max_prefix=4),
        ValueError,
        "min_prefix is above max_prefix",
    ),
    "a prefix past the width of IPv4": (
        lambda: Ipv4NetworkFormat(min_prefix=33),
        ValueError,
        "min_prefix is outside 0 to 32",
    ),
    "a prefix past the width of IPv6": (
        lambda: Ipv6NetworkFormat(max_prefix=129),
        ValueError,
        "max_prefix is outside 0 to 128",
    ),
    "a level past 4": (
        lambda: UriTemplateFormat(max_level=5),
        ValueError,
        "max_level is outside 1 to 4",
    ),
    "a level of 0": (
        lambda: UriTemplateFormat(max_level=0),
        ValueError,
        "max_level is outside 1 to 4",
    ),
    "empty schemes": (
        lambda: IriFormat(schemes=[]),
        ValueError,
        "schemes is empty, and admits nothing",
    ),
    "networks that are no iterable": (
        lambda: Ipv4AddressFormat(within=5),  # type: ignore[arg-type]
        TypeError,
        "within must be an iterable of networks, not int",
    ),
    "excluding that is no iterable": (
        lambda: Ipv4NetworkFormat(excluding=None.__class__),  # type: ignore[arg-type]
        TypeError,
        "excluding must be an iterable of networks, not type",
    ),
    "a network that is no network": (
        lambda: Ipv4AddressFormat(within=[5]),
        TypeError,
        "within holds a int, and no network",
    ),
    "a network of a zone": (
        lambda: Ipv6AddressFormat(within=[ip_network("fe80::%eth0/64")]),
        ValueError,
        "a network with a zone identifier is no network of the library",
    ),
    "bits past the width": (
        lambda: Ipv4AddressFormat.STANDARD.write_value(2**32),
        ValueError,
        "bits is outside 0 to 2^32 - 1",
    ),
    "a part that is no int": (
        lambda: Ipv4NetworkFormat.STANDARD.write_value(0, True),
        TypeError,
        "prefix_length must be an int, not bool",
    ),
    "a grammar that is none": (
        lambda: IriFormat(grammar="url"),  # type: ignore[arg-type]
        ValueError,
        "grammar is neither 'iri' nor 'uri'",
    ),
    "a width that is none": (
        lambda: EuiFormat(width="eui32"),  # type: ignore[arg-type]
        ValueError,
        "width is neither 'eui48' nor 'eui64'",
    ),
    "a refusal that lacks a method": (
        lambda: IriFormat(read_refusal=object()),  # type: ignore[arg-type]
        TypeError,
        "read_refusal has no method syntax, which a refusal answers",
    ),
}


@pytest.mark.parametrize("name", sorted(OPTION_MESSAGES))
def test_an_option_that_makes_no_format_says_why(name: str) -> None:
    call, kind, message = OPTION_MESSAGES[name]
    with pytest.raises(kind) as raised:
        call()
    assert str(raised.value) == message
    assert type(raised.value) is kind


def _option_templates() -> set[str]:
    """The messages of every ``raise ValueError`` or ``TypeError`` of an option, in the source."""
    found: set[str] = set()
    for path in sorted(Path(library.__file__).parent.glob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not (
                isinstance(node, ast.Raise)
                and isinstance(node.exc, ast.Call)
                and isinstance(node.exc.func, ast.Name)
                and node.exc.func.id in ("ValueError", "TypeError")
                and node.exc.args
            ):
                continue
            argument = node.exc.args[0]
            if isinstance(argument, ast.Constant):
                template = str(argument.value)
            elif isinstance(argument, ast.JoinedStr):
                template = "".join(
                    str(part.value) if isinstance(part, ast.Constant) else "{}"
                    for part in argument.values
                )
            else:
                continue
            if re.search(
                r"min_|max_|within|excluding|schemes"
                r"|^\{\} (must be an? (int|bool|iterable)|holds|is)",
                template,
            ):
                found.add(template)
    return found


def test_every_option_message_of_the_source_is_compared_whole() -> None:
    templates = _option_templates()
    assert len(templates) >= 14
    compared = [message for _, _, message in OPTION_MESSAGES.values()]
    for template in sorted(templates):
        pattern = re.compile("^" + re.escape(template).replace(r"\{\}", r".+") + "$")
        assert any(pattern.match(message) for message in compared), template


# Each refusal of a value that no text of the form spells, the value that makes it, and its
# message whole.
UNWRITABLE: dict[str, tuple[Callable[[], object], str]] = {
    "SCOPED_ADDRESS": (
        lambda: Ipv6AddressFormat.STANDARD.write(IPv6Address("fe80::1%eth0")),
        "the value is an IPv6 address with a zone identifier, which no text of the form holds",
    ),
    "EUI_WIDTH": (
        lambda: EuiFormat.STANDARD.write(bytes(8)),
        "the value is an EUI of another width than the format's",
    ),
    "PREFIX_LENGTH": (
        lambda: Ipv4NetworkFormat.STANDARD.write_value(0, 33),
        "the prefix length is outside 0 to the width of the family's address",
    ),
    "CODE_POINT": (
        lambda: library.encode_punycode("a" + chr(0xD800)),
        "the text holds a lone surrogate",
    ),
}


@pytest.mark.parametrize("name", sorted(UNWRITABLE))
def test_every_unwritable_message_is_compared_whole(name: str) -> None:
    call, message = UNWRITABLE[name]
    with pytest.raises(InternetTextError) as raised:
        call()
    assert raised.value.reason == name
    assert str(raised.value) == message
    assert raised.value.args == (message, name)
    assert set(UNWRITABLE) == set(get_args(InternetTextReason))
