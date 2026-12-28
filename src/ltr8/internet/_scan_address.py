"""
The scans of an address, a network and an EUI over a plain ``str``, from ``pos`` to ``end``: the
octets read, or the refusal. A character is looked at against ASCII's digits and letters, and never
through the host's classes: ``int`` takes ``+80``, ``8_0`` and the digits of every script.
"""

from types import MappingProxyType

from ._errors import Fail

DIGITS = frozenset("0123456789")
HEX = frozenset("0123456789abcdefABCDEF")
_HEX_VALUE = MappingProxyType({c: int(c, 16) for c in HEX})

IPV4_WIDTH = 32
IPV6_WIDTH = 128


def scan_ipv4(
    s: str, pos: int, end: int, octet: int = 0, found: list[int] | None = None
) -> bytes | Fail:
    """
    The decimal octets from number ``octet`` to the fourth. Past the first, ``pos`` is at the point
    before the octet, and ``found`` holds the octets before it.
    """
    octets = [] if found is None else found
    while octet < 4:
        if octet:
            if pos == end:
                return Fail("UNEXPECTED_END", end)
            if s[pos] != ".":
                return Fail("UNEXPECTED_CHARACTER", pos)
            pos += 1
        if pos == end:
            return Fail("UNEXPECTED_END", end)
        if s[pos] not in DIGITS:
            return Fail("UNEXPECTED_CHARACTER", pos)
        value = ord(s[pos]) - 48
        pos += 1
        while pos < end and s[pos] in DIGITS:
            if value == 0:
                return Fail("LEADING_ZERO", pos)
            value = value * 10 + ord(s[pos]) - 48
            if value > 255:
                return Fail("OCTET_ABOVE_255", pos)
            pos += 1
        octets.append(value)
        octet += 1
    if pos < end:
        return Fail("OCTET_COUNT" if s[pos] == "." else "UNEXPECTED_CHARACTER", pos)
    return bytes(octets)


def scan_ipv6(s: str, pos: int, end: int) -> bytes | Fail:
    """RFC 4291 section 2.2's forms: groups, a ``::`` once, and a dotted quad as the last two."""
    groups: list[int] = []
    # How many groups stand before the ``::``, or -1 where there is none.
    compressed = -1
    if pos < end and s[pos] == ":":
        if pos + 1 == end:
            return Fail("UNEXPECTED_END", end)
        if s[pos + 1] != ":":
            return Fail("UNEXPECTED_CHARACTER", pos + 1)
        compressed = 0
        pos += 2
    while pos < end or compressed < 0:
        room = 8 if compressed < 0 else 7
        if pos == end:
            return Fail("UNEXPECTED_END", end)
        if len(groups) == room:
            return Fail("GROUP_COUNT", pos)
        first = pos
        if s[pos] not in HEX:
            return Fail("UNEXPECTED_CHARACTER", pos)
        value = _HEX_VALUE[s[pos]]
        pos += 1
        while pos < end and s[pos] in HEX:
            if pos - first == 4:
                return Fail("GROUP_TOO_LONG", pos)
            value = value << 4 | _HEX_VALUE[s[pos]]
            pos += 1
        if pos < end and s[pos] == ".":
            return _dotted(s, first, pos, end, groups, compressed)
        groups.append(value)
        if pos == end:
            break
        if s[pos] != ":":
            return Fail("UNEXPECTED_CHARACTER", pos)
        if pos + 1 < end and s[pos + 1] == ":":
            if compressed >= 0:
                return Fail("SECOND_COMPRESSION", pos + 1)
            if len(groups) == 8:
                return Fail("GROUP_COUNT", pos)
            compressed = len(groups)
            pos += 2
        else:
            if len(groups) == room:
                return Fail("GROUP_COUNT", pos)
            pos += 1
            if pos == end:
                return Fail("UNEXPECTED_END", end)
    if compressed < 0 and len(groups) < 8:
        return Fail("UNEXPECTED_END", end)
    return _octets_of(groups, compressed)


def _dotted(
    s: str, first: int, dot: int, end: int, groups: list[int], compressed: int
) -> bytes | Fail:
    """The dotted quad whose first decimal octet runs from ``first`` to the point at ``dot``."""
    # In an address with no ``::`` the quad is the last two of eight groups, and with one it needs
    # room for two more.
    if (len(groups) != 6) if compressed < 0 else (len(groups) > 5):
        return Fail("GROUP_COUNT", dot)
    for i in range(first, dot):
        # A loop and no generator: a quiet read makes no exception.
        if s[i] not in DIGITS:
            return Fail("UNEXPECTED_CHARACTER", dot)
    if dot - first > 1 and s[first] == "0":
        return Fail("LEADING_ZERO", dot)
    value = 0
    for i in range(first, dot):
        value = value * 10 + ord(s[i]) - 48
        if value > 255:
            return Fail("OCTET_ABOVE_255", dot)
    quad = scan_ipv4(s, dot, end, 1, [value])
    if isinstance(quad, Fail):
        return quad
    groups += [quad[0] << 8 | quad[1], quad[2] << 8 | quad[3]]
    return _octets_of(groups, compressed)


def _octets_of(groups: list[int], compressed: int) -> bytes:
    if compressed >= 0:
        groups = groups[:compressed] + [0] * (8 - len(groups)) + groups[compressed:]
    return b"".join(group.to_bytes(2, "big") for group in groups)


def scan_network(s: str, width: int) -> tuple[bytes, int] | Fail:
    """
    A network of the family whose address is ``width`` bits: an address, one ``/``, and a prefix
    length of one to three digits, no leading zero, at most ``width``. Judged in that order: the
    slash, the length, the address.
    """
    slash = s.find("/")
    if slash < 0:
        return Fail("SLASH", len(s))
    second = s.find("/", slash + 1)
    if second >= 0:
        return Fail("SLASH", second)
    start = slash + 1
    if start == len(s):
        return Fail("PREFIX_LENGTH", start)
    length = 0
    for i in range(start, len(s)):
        if s[i] not in DIGITS or i - start == 3 or (i > start and length == 0):
            return Fail("PREFIX_LENGTH", i)
        length = length * 10 + ord(s[i]) - 48
    if length > width:
        return Fail("PREFIX_ABOVE_WIDTH", start)
    address = scan_ipv4(s, 0, slash) if width == IPV4_WIDTH else scan_ipv6(s, 0, slash)
    if isinstance(address, Fail):
        return Fail("ADDRESS", address.index)
    return address, length


def scan_eui(s: str, count: int) -> bytes | Fail:
    """
    ``count`` octets, 6 or 8, of two hexadecimal digits each, separated by ``-`` or by ``:``
    throughout, which the third place chooses. Each character up to the form's length is judged
    from the left, and then the length.
    """
    size = 3 * count - 1
    separator = ""
    for i in range(min(len(s), size)):
        c = s[i]
        if i % 3 == 2:
            if (c not in ("-", ":")) if i == 2 else c != separator:
                return Fail("SEPARATOR", i)
            separator = c
        elif c not in HEX:
            return Fail("DIGIT", i)
    if len(s) != size:
        return Fail("LENGTH", min(len(s), size))
    return bytes(_HEX_VALUE[s[i]] << 4 | _HEX_VALUE[s[i + 1]] for i in range(0, size, 3))
