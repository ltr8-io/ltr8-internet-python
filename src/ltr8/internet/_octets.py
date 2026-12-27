"""
A text given as octets: its UTF-8, read in place, each maximal subpart of an ill-formed sequence
(the Unicode Standard, section 3.9) read as one lone surrogate, which no format admits, so that it
is refused where a lone surrogate would be, for the same reason, at its first octet. An index of a
refusal counts octets. Nothing here raises for octets that are no UTF-8: a quiet read makes no
exception.
"""

import re
from operator import index
from typing import TypeAlias

from ltr8.unicode_units import utf8_refusal

Octets: TypeAlias = bytes | bytearray | memoryview

# What a maximal subpart reads as: a lone surrogate, which no UTF-8 encodes, so that no text of
# octets holds one of its own.
SUBPART = "\udcff"


def is_octets(text: object) -> bool:
    """Whether the text is octets, of a type a read takes."""
    return isinstance(text, bytes | bytearray | memoryview)


def byte_view(octets: Octets) -> memoryview:
    """
    The octets as one view of bytes, which the caller releases, so that a ``bytearray`` can be
    resized after a read, a refused one among them.
    """
    whole = memoryview(octets)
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
_REPLACEMENT = re.compile(b"\xef\xbf\xbd")


class Decoded:
    """
    The text that a range of octets reads as, and where a code point of it begins among the
    octets. Only a refusal asks where, so it is found only then, while the octets are held.
    """

    __slots__ = ("_end", "_start", "_view", "text")

    text: str
    _view: memoryview
    _start: int
    _end: int

    def __init__(self, view: memoryview, start: int, end: int) -> None:
        self._view, self._start, self._end = view, start, end
        # The host's decoder writes one U+FFFD for each maximal subpart, as Unicode section 3.9
        # recommends. Where the octets hold no U+FFFD of their own, each is a subpart.
        text = str(view[start:end], "utf-8", "replace")
        if "\ufffd" not in text:
            self.text = text
        elif _REPLACEMENT.search(view, start, end) is None:
            self.text = str.replace(text, "\ufffd", SUBPART)
        else:
            self.text = self._each_subpart()

    def _each_subpart(self) -> str:
        view, at, end = self._view, self._start, self._end
        pieces: list[str] = []
        while True:
            refusal = utf8_refusal(view, at, end)
            if refusal is None:
                pieces.append(str(view[at:end], "utf-8"))
                return "".join(pieces)
            # Judged as UTF-8 already: the host's decoder, which agrees with Table 3-7, raises
            # nothing.
            pieces.append(str(view[at : refusal.index], "utf-8"))
            pieces.append(SUBPART)
            at = refusal.index + refusal.length

    def octet_index(self, at: int) -> int:
        """The index among the octets of the code point at ``at`` of the text, or of its end."""
        view, octet, end = self._view, self._start, self._end
        count = 0
        while True:
            refusal = utf8_refusal(view, octet, end)
            stop = end if refusal is None else refusal.index
            run = self.text[count : count + _code_points(view, octet, stop)]
            if at <= count + len(run) or refusal is None:
                return octet + len(str.encode(run[: at - count], "utf-8"))
            count += len(run)
            if at == count:
                return refusal.index
            count += 1
            octet = refusal.index + refusal.length


def _code_points(view: memoryview, start: int, end: int) -> int:
    """How many code points the octets of the range, which are UTF-8, are."""
    return len(str(view[start:end], "utf-8"))


def range_text(text: object, pos: int, endpos: int) -> str | None:
    """The text that the range of octets reads as, or None where ``text`` is no octets."""
    if not is_octets(text):
        return None
    view = byte_view(text)  # type: ignore[arg-type]
    try:
        start, end = octet_span(view, pos, endpos)
        return Decoded(view, start, end).text
    finally:
        view.release()
