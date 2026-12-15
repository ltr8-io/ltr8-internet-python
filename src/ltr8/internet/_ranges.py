"""RFC 3987 section 2.2's ``ucschar`` and ``iprivate``, as the body of a regex class."""

_UCSCHAR_RANGES = (
    (0x00A0, 0xD7FF),
    (0xF900, 0xFDCF),
    (0xFDF0, 0xFFEF),
    *((plane << 16, (plane << 16) | 0xFFFD) for plane in range(1, 14)),
    (0xE1000, 0xEFFFD),
)
_IPRIVATE_RANGES = ((0xE000, 0xF8FF), (0xF0000, 0xFFFFD), (0x100000, 0x10FFFD))


def _body(ranges: tuple[tuple[int, int], ...]) -> str:
    return "".join(f"{chr(low)}-{chr(high)}" for low, high in ranges)


UCSCHAR = _body(_UCSCHAR_RANGES)
IPRIVATE = _body(_IPRIVATE_RANGES)
