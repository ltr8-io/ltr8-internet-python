"""
The scan of a URI or IRI reference over a plain ``str``: RFC 3986 Appendix A's ``URI-reference`` or
RFC 3987 section 2.2's ``IRI-reference``, which adds ``ucschar`` where ``unreserved`` stands and
``iprivate`` in the query. Nothing is resolved, normalised, case-folded or percent-decoded. The
delimiters are found first, and each component is judged over its span from the left.

A character is looked at against ASCII's by a class that names each of them, and never by the
host's ``\\d``, ``\\w`` or ``str.isalnum``.
"""

import re
from dataclasses import dataclass
from types import MappingProxyType

from ._errors import Fail
from ._ranges import IPRIVATE, UCSCHAR
from ._scan_address import HEX, scan_ipv4, scan_ipv6

_UNRESERVED = r"A-Za-z0-9\-._~"
_SUB_DELIMS = r"!$&'()*+,;="
# ucschar: the planes 1 to 13, and the 14th from U+E1000, each but the two last code points of it.
_NOT_ASCII = re.compile("[^\x00-\x7f]")
_SCHEME = re.compile("[A-Za-z][A-Za-z0-9+.-]*:")
_ZERO_OR_MORE_DIGITS = re.compile("[0-9]*")
_IP_FUTURE = re.compile(r"[vV][0-9A-Fa-f]+\.[A-Za-z0-9\-._~!$&'()*+,;=:]+")
IPRIVATE_ONLY = re.compile(f"[{IPRIVATE}]")


def _run(extra: str, *, iri: bool, private: bool = False) -> re.Pattern[str]:
    """The characters of a component that need no judgement: a run of them, possibly none."""
    beyond = (UCSCHAR + (IPRIVATE if private else "")) if iri else ""
    return re.compile(f"[{_UNRESERVED}{_SUB_DELIMS}{re.escape(extra)}{beyond}]*")


# Each is made once, and read and never changed.
_RUNS = MappingProxyType(
    {
        (iri, extra, private): _run(extra, iri=iri, private=private)
        for iri in (False, True)
        for extra, private in (("", False), (":", False), (":@/", False), (":@/?", False))
    }
    | {(True, ":@/?", True): _run(":@/?", iri=True, private=True)}
)


@dataclass(frozen=True, slots=True)
class Parts:
    """The components of a reference, each the substring that the text holds, or None."""

    scheme: str | None
    userinfo: str | None
    host: str | None
    host_kind: str | None
    port: str | None
    path: str
    query: str | None
    fragment: str | None


def scan_reference(
    s: str, *, iri: bool, refuse_relative: bool = False, refuse_fragment: bool = False
) -> Parts | Fail:
    """
    The reference read from the left, a character beyond ASCII of a URI refused first. Under
    ``refuse_relative`` a reference with no scheme is refused once the delimiters are found, before
    every component; under ``refuse_fragment`` one with a fragment is refused at its ``#``, after
    the query and before the fragment's characters.
    """
    if not iri:
        beyond = _NOT_ASCII.search(s)
        if beyond is not None:
            return Fail("NON_ASCII", beyond.start())
    size = len(s)
    fragment_at = s.find("#")
    after_query = size if fragment_at < 0 else fragment_at
    query_at = s.find("?", 0, after_query)
    hier_end = after_query if query_at < 0 else query_at
    scheme = None
    at = 0
    found = _SCHEME.match(s, 0, hier_end)
    if found is not None:
        scheme = s[: found.end() - 1]
        at = found.end()
    elif refuse_relative:
        # The fault is an absence, which the family's rule puts at the start.
        return Fail("MISSING_SCHEME", 0)
    userinfo = host = host_kind = port = None
    if s.startswith("//", at, hier_end):
        authority_end = s.find("/", at + 2, hier_end)
        if authority_end < 0:
            authority_end = hier_end
        authority = _scan_authority(s, at + 2, authority_end, iri)
        if isinstance(authority, Fail):
            return authority
        userinfo, host, host_kind, port = authority
        at = authority_end
    elif scheme is None:
        first_end = s.find("/", at, hier_end)
        colon = s.find(":", at, hier_end if first_end < 0 else first_end)
        if colon >= 0:
            return Fail("COLON_IN_FIRST_SEGMENT", colon)
    refused = _characters(s, at, hier_end, ":@/", iri, private=False)
    if refused is not None:
        return refused
    path = s[at:hier_end]
    query = fragment = None
    if query_at >= 0:
        refused = _characters(s, query_at + 1, after_query, ":@/?", iri, private=iri)
        if refused is not None:
            return refused
        query = s[query_at + 1 : after_query]
    if fragment_at >= 0:
        if refuse_fragment:
            return Fail("FRAGMENT", fragment_at)
        refused = _characters(s, fragment_at + 1, size, ":@/?", iri, private=False)
        if refused is not None:
            return refused
        fragment = s[fragment_at + 1 :]
    return Parts(scheme, userinfo, host, host_kind, port, path, query, fragment)


def _scan_authority(
    s: str, start: int, end: int, iri: bool
) -> tuple[str | None, str, str, str | None] | Fail:
    host_from = start
    userinfo = None
    at = s.find("@", start, end)
    if at >= 0:
        refused = _characters(s, start, at, ":", iri, private=False)
        if refused is not None:
            return refused
        userinfo = s[start:at]
        host_from = at + 1
    if host_from < end and s[host_from] == "[":
        close = s.find("]", host_from, end)
        if close < 0:
            return Fail("UNCLOSED_IP_LITERAL", host_from)
        literal_from = host_from + 1
        if s[literal_from : literal_from + 1] in ("v", "V"):
            if _IP_FUTURE.fullmatch(s, literal_from, close) is None:
                return Fail("IP_FUTURE", literal_from)
            kind = "ip-future"
        else:
            if isinstance(scan_ipv6(s, literal_from, close), Fail):
                return Fail("IPV6_ADDRESS", literal_from)
            kind = "ipv6"
        host = s[literal_from:close]
        host_to = close + 1
        if host_to < end and s[host_to] != ":":
            return Fail("AFTER_IP_LITERAL", host_to)
    else:
        colon = s.find(":", host_from, end)
        host_to = end if colon < 0 else colon
        if not isinstance(scan_ipv4(s, host_from, host_to), Fail):
            kind = "ipv4"
        else:
            refused = _characters(s, host_from, host_to, "", iri, private=False)
            if refused is not None:
                return refused
            kind = "reg-name"
        host = s[host_from:host_to]
    port = None
    if host_to < end:
        digits = _ZERO_OR_MORE_DIGITS.match(s, host_to + 1, end)
        if digits is None or digits.end() < end:
            return Fail("PORT", host_to + 1 if digits is None else digits.end())
        port = s[host_to + 1 : end]
    return userinfo, host, kind, port


def _characters(
    s: str, start: int, end: int, extra: str, iri: bool, *, private: bool
) -> Fail | None:
    """The refusal of the first character of ``s[start:end]`` that its component may not hold."""
    run = _RUNS[(iri, extra, private)]
    at = start
    while True:
        at = run.match(s, at, end).end()  # type: ignore[union-attr]
        if at == end:
            return None
        character = s[at]
        if character == "%":
            if at + 2 >= end or s[at + 1] not in HEX or s[at + 2] not in HEX:
                return Fail("PERCENT_ENCODING", at)
            at += 3
        elif character < "\x80":
            return Fail("CHARACTER", at)
        elif IPRIVATE_ONLY.match(character):
            return Fail("PRIVATE_USE", at)
        else:
            return Fail("NOT_UCSCHAR", at)
