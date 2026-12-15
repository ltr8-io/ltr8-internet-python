"""
Every refusal's message, compared whole: its sentence, with the index it names. The texts are those
of the suite, read as a range of a larger text that starts past 0, so that the index is counted from
the whole text's start. No message quotes a character of the text: ``test_refusals.py`` holds that.
"""

from collections.abc import Callable

import pytest

from ltr8.internet import InternetSyntaxError
from tests.suite_reader import Refused
from tests.test_conformance_suite import _AFTER, _BEFORE, _PLAIN, DECLARED, _cases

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
    ("ipv4", "OCTET_ABOVE_255"): "the decimal octet that ends at index {} is above 255",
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
    ("ipv6", "OCTET_ABOVE_255"): "the decimal octet that ends at index {} is above 255",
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
    ("punycode", "TOO_LONG"): "the Punycode is longer than 256 octets",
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


def test_every_message_is_compared_whole() -> None:
    seen: set[tuple[str, str]] = set()
    for case in _cases():
        key = (case.format, getattr(case.outcome, "reason", ""))
        if (
            case.capabilities & DECLARED
            or not isinstance(case.outcome, Refused)
            or case.value is not None
            or case.options
            or case.format not in _PLAIN
            or key not in MESSAGES
            or key in seen
        ):
            continue
        read = _PLAIN[case.format][0]
        start = len(_BEFORE)
        error = _refusal(
            read, _BEFORE + str(case.text) + _AFTER, start, start + len(str(case.text))
        )
        seen.add(key)
        index = getattr(error, "index", None)
        expected = MESSAGES[key].format(index) if "{}" in MESSAGES[key] else MESSAGES[key]
        assert str(error) == expected, case.id
        assert error.args == (expected, case.outcome.reason, index), case.id
    assert seen == set(MESSAGES)
