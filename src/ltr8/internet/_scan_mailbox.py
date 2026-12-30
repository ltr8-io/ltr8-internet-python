"""
The scan of a mailbox, and of a host and port, over a plain ``str``. A mailbox is
``local-part "@" domain`` by the owner's ruling, an SMTP mailbox: a local part of RFC 5322 section
3.2.3's ``dot-atom-text`` of at most 64 octets, and a domain that is a host name, or under
``allow_dot_atom_domain`` any ``dot-atom-text``.
"""

import re
from dataclasses import dataclass

from ltr8.unicode_units import is_longer_than_utf8

from ._errors import Fail
from ._scan_address import DIGITS
from ._scan_name import Name, scan_host, scan_host_name

_ATEXT = r"A-Za-z0-9!#$%&'*+\-/=?^_`{|}~"
_BEYOND = r"\u0080-\ud7ff\ue000-\U0010ffff"
_ATEXT_RUN = re.compile(f"[{_ATEXT}]*")
_ATEXT_BEYOND_RUN = re.compile(f"[{_ATEXT}{_BEYOND}]*")
_NOT_ASCII = re.compile("[^\x00-\x7f]")
_ZEROS = re.compile("0*")
_LONGEST_LOCAL_PART = 64
_LARGEST_PORT = 65535


@dataclass(frozen=True, slots=True)
class Address:
    """A mailbox read: the text before the first ``@`` and the text after it."""

    local_part: str
    domain: str


def scan_mailbox(s: str, *, dot_atom_domain: bool, internationalized: bool) -> Address | Fail:
    """
    The local part from the left up to the first ``@``; then ``MISSING_AT``,
    ``LOCAL_PART_TOO_LONG`` and ``EMPTY_DOMAIN``; then a second ``@``; then, without
    ``internationalized``, a character beyond ASCII in the domain; then the domain as a host name.
    Under ``dot_atom_domain`` the whole text is read from the left, the domain as the local part
    is.
    """
    run = _ATEXT_BEYOND_RUN if internationalized else _ATEXT_RUN
    size = len(s)
    at = -1
    start = 0
    # Whether the character before the one at ``start`` is of an atom.
    in_atom = False
    while start < size:
        found = run.match(s, start)
        if found is not None and found.end() > start:
            start = found.end()
            in_atom = True
            if start == size:
                break
        c = s[start]
        if c == ".":
            if not in_atom:
                return Fail("EMPTY_ATOM", start)
            in_atom = False
        elif c == "@":
            if at >= 0:
                return Fail("SECOND_AT", start)
            if start == 0:
                return Fail("EMPTY_LOCAL_PART", start)
            if not in_atom:
                return Fail("EMPTY_ATOM", start)
            at = start
            in_atom = False
            if not dot_atom_domain:
                break
        else:
            return Fail("CHARACTER", start)
        start += 1
    if at < 0:
        return Fail("MISSING_AT", size)
    if not dot_atom_domain and _too_long_local_part(s, at):
        return Fail("LOCAL_PART_TOO_LONG", None)
    if at == size - 1:
        return Fail("EMPTY_DOMAIN", size)
    if dot_atom_domain:
        if not in_atom:
            return Fail("EMPTY_ATOM", size)
        return Address(s[:at], s[at + 1 :])
    second = s.find("@", at + 1)
    if second >= 0:
        return Fail("SECOND_AT", second)
    if not internationalized:
        beyond = _NOT_ASCII.search(s, at + 1)
        if beyond is not None:
            return Fail("CHARACTER", beyond.start())
    name = scan_host_name(s, at + 1, size)
    if isinstance(name, Fail):
        if name.index is None:
            return Fail("DOMAIN_TOO_LONG", None)
        return Fail("DOMAIN", name.index)
    return Address(s[:at], s[at + 1 :])


def _too_long_local_part(s: str, at: int) -> bool:
    # RFC 5321 section 4.5.3.1.1 states the 64 in octets, so they stay octets.
    return is_longer_than_utf8(s, _LONGEST_LOCAL_PART, 0, at)


@dataclass(frozen=True, slots=True)
class HostAndPort:
    """A host and port read: the host as ``scan_host`` reads it, and a port or None."""

    host: Name | bytes
    port: int | None


def scan_host_port(
    s: str, *, refuse_idn: bool = False, refuse_no_port: bool = False
) -> HostAndPort | Fail:
    """
    ``host [":" port]``. The delimiters are found first, then the host is read as ``host`` reads
    it, a name under ``refuse_idn``, then under ``refuse_no_port`` the port's absence, then the
    port's characters, then its value, 0 to 65535, leading zeros read as the number.
    """
    size = len(s)
    if s.startswith("["):
        close = s.find("]")
        if close < 0:
            return Fail("UNCLOSED_IP_LITERAL", 0)
        host_to = close + 1
        if host_to < size and s[host_to] != ":":
            return Fail("AFTER_IP_LITERAL", host_to)
        colon = host_to if host_to < size else -1
    else:
        colon = s.find(":")
        if colon >= 0:
            second = s.find(":", colon + 1)
            if second >= 0:
                return Fail("UNBRACKETED_IPV6", second)
        host_to = colon if colon >= 0 else size
    host = scan_host(s, 0, host_to, refuse_idn=refuse_idn)
    if isinstance(host, Fail):
        reason = "HOST_TOO_LONG" if host.reason == "NAME_TOO_LONG" else "HOST"
        return Fail(reason, host.index, host.reason)
    if refuse_no_port and (colon < 0 or colon + 1 == size):
        return Fail("MISSING_PORT", size)
    port = None
    if colon >= 0 and colon + 1 < size:
        first = colon + 1
        for i in range(first, size):
            if s[i] not in DIGITS:
                return Fail("PORT", i)
        # Leading zeros are the number, and nothing bounds them: ``int`` is given five digits.
        digits = _ZEROS.match(s, first).end()  # type: ignore[union-attr]
        if size - digits > 5:
            return Fail("PORT_RANGE", first)
        port = int(s[digits:]) if digits < size else 0
        if port > _LARGEST_PORT:
            return Fail("PORT_RANGE", first)
    return HostAndPort(host, port)
