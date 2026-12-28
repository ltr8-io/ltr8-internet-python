"""
A text given as octets: its UTF-8, read in place, each maximal subpart of an ill-formed sequence
(the Unicode Standard, section 3.9) read as one lone surrogate, which no format admits, so that it
is refused where a lone surrogate would be, for the same reason, at its first octet. An index of a
refusal counts octets, and is found by a refusal alone. Nothing here raises for octets that are no
UTF-8, and nothing calls a library: a quiet read makes no exception.
"""

import re
from operator import index
from typing import TypeAlias, TypeGuard

Octets: TypeAlias = bytes | bytearray | memoryview

# What a maximal subpart reads as: a lone surrogate, which no UTF-8 encodes, so that no text of
# octets holds one of its own.
SUBPART = "\udcff"


def is_octets(text: object) -> TypeGuard[Octets]:
    """Whether the text is octets, of a type a read takes."""
    # By the object's own type, which its ``__class__`` cannot claim.
    return issubclass(type(text), bytes | bytearray | memoryview)


def byte_view(octets: Octets) -> memoryview:
    """
    The octets as one view of bytes, which the caller releases, so that a ``bytearray`` can be
    resized after a read, a refused one among them. The view of a subclass of ``bytes`` or of
    ``bytearray`` is the built-in type's own, and never the subclass's ``__buffer__``; the host
    still calls a ``bytearray`` subclass's ``__release_buffer__`` when the view is released.
    """
    # From Python 3.12 ``memoryview`` asks a subclass's own ``__buffer__``, so a subclass's view
    # is the built-in type's, of flags 0, ``inspect.BufferFlags.SIMPLE``. No class extends
    # ``memoryview``.
    kind = type(octets)
    if kind is bytes or kind is bytearray or kind is memoryview:
        whole = memoryview(octets)
    elif issubclass(kind, bytes):
        whole = bytes.__buffer__(octets, 0)  # type: ignore[arg-type]
    else:
        whole = bytearray.__buffer__(octets, 0)  # type: ignore[arg-type]
    if not whole.c_contiguous:
        whole.release()
        raise TypeError("the octets must be one run of bytes")
    if whole.format == "B" and whole.ndim == 1:
        return whole
    if whole.itemsize != 1:
        whole.release()
        raise TypeError("the octets must be a run of bytes, not of wider items")
    view = whole.cast("B")
    whole.release()
    return view


def octet_span(view: memoryview, pos: int, endpos: int) -> tuple[int, int]:
    """The range of the octets that ``pos`` and ``endpos`` give, held to them as ``re`` holds it."""
    size = len(view)
    start = min(max(index(pos), 0), size)
    return start, max(min(index(endpos), size), start)


# The UTF-8 of U+FFFD, which the host's decoder writes for each maximal subpart too.
_OWN = b"\xef\xbf\xbd"
_OWN_SEARCH = re.compile(re.escape(_OWN))

# The maximal subparts of more than one octet, as the decoder's ``surrogateescape`` writes them, a
# lone surrogate an octet: a lead octet and the octets that Table 3-7 lets follow it, short of a
# whole sequence. A lead octet begins a subpart wherever it is one, so each is found alone.
_THREE = re.compile(
    "\udcf0[\udc90-\udcbf][\udc80-\udcbf]|[\udcf1-\udcf3][\udc80-\udcbf]{2}"
    "|\udcf4[\udc80-\udc8f][\udc80-\udcbf]"
)
_TWO = re.compile(
    "\udce0[\udca0-\udcbf]|\udced[\udc80-\udc9f]|[\udce1-\udcec\udcee\udcef][\udc80-\udcbf]"
    "|\udcf0[\udc90-\udcbf]|[\udcf1-\udcf3][\udc80-\udcbf]|\udcf4[\udc80-\udc8f]"
)


# The noncharacters U+FDD0 to U+FDEF, each of three octets as U+FFFD is: one that the octets do not
# hold stands for their own U+FFFD while they are decoded.
_STANDS_IN = tuple(chr(code) for code in range(0xFDD0, 0xFDF0))


def decoded(view: memoryview, start: int, end: int) -> str:
    """
    The text that the range of octets reads as, decoded once, each maximal subpart a ``SUBPART``.
    The host's decoder writes one U+FFFD for each maximal subpart, as Unicode section 3.9
    recommends, so where the octets hold no U+FFFD of their own each U+FFFD is a subpart. Where
    they hold one, each is first written as a noncharacter that they do not hold: both are whole
    sequences, and ``EF`` continues none, so no subpart begins or ends otherwise. Where they hold
    every one of the 32, they are cut at each U+FFFD of their own, and each piece is decoded alone.
    """
    if _OWN_SEARCH.search(view, start, end) is None:
        return str.replace(str(view[start:end], "utf-8", "replace"), "\ufffd", SUBPART)
    raw = view[start:end].tobytes()
    for stand_in in _STANDS_IN:
        written = str.encode(stand_in)
        if written not in raw:
            text = str(raw.replace(_OWN, written), "utf-8", "replace")
            return str.replace(str.replace(text, "\ufffd", SUBPART), stand_in, "\ufffd")
    return "\ufffd".join(
        [
            str.replace(str(piece, "utf-8", "replace"), "\ufffd", SUBPART)
            for piece in raw.split(_OWN)
        ]
    )


def octet_index(view: memoryview, start: int, end: int, at: int) -> int:
    """
    The index among the octets of the code point at ``at`` of the text that the range reads as, or
    of its end. A refusal alone asks it. The octets that ``at`` code points can be, four each at
    most, are decoded with each octet of a subpart a lone surrogate of its own. A subpart of two
    octets or three is then one character of as many octets, so that each subpart is one code
    point, as it is in the text, and the octets of the text before ``at`` are counted in place.
    """
    escaped = str(view[start : min(end, start + 4 * at)], "utf-8", "surrogateescape")
    marked = _TWO.sub("\u0080", _THREE.sub("\u0800", escaped))
    head = str.__getitem__(marked, slice(0, at))
    return start + len(str.encode(head, "utf-8", "surrogateescape"))


def range_text(text: object, pos: int, endpos: int) -> str | None:
    """The text that the range of octets reads as, or None where ``text`` is no octets."""
    if not is_octets(text):
        return None
    view = byte_view(text)
    try:
        start, end = octet_span(view, pos, endpos)
        return decoded(view, start, end)
    finally:
        view.release()
