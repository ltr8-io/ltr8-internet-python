"""
What every format shares: the faults a read finds, the judgement of a range that answers one of
them or what the range is, the refusals that a fault is turned into, and immutability, equality,
``repr`` and pickle. A read here raises nothing for a text refused: a quiet read and a check make
no exception, and only a raising read turns a fault into what the format's refusal answers.
"""

from dataclasses import dataclass
from functools import partial
from typing import Any, ClassVar, cast

from ltr8.unicode_units import code_point_length

from ._errors import (
    Constraint,
    Fail,
    InternetConstraintError,
    InternetSyntaxError,
    InternetTextReason,
    constraint_of,
    message_of,
    unwritable_of,
)
from ._frozen import real
from ._octets import Octets, byte_view, decoded, is_octets, octet_index, octet_span
from ._text import WHOLE, is_longer_than, is_shorter_than, part, span

END = WHOLE


class Fault:
    """A refusal found by a judgement, before it is an exception. A ``Fail`` is one of syntax."""

    __slots__ = ()


@dataclass(frozen=True, slots=True)
class LengthFault(Fault):
    """The text is of a length that ``constraint`` refuses, held to ``bound`` code points."""

    constraint: Constraint
    bound: int


@dataclass(frozen=True, slots=True)
class ConstraintFault(Fault):
    """The value read is one that ``constraint`` refuses, and ``handed`` what its refusal is."""

    constraint: Constraint
    handed: tuple[Any, ...] = ()


@dataclass(frozen=True, slots=True)
class BoundFault(Fault):
    """The value read has a figure, ``figure``, past the ``bound`` that ``constraint`` names."""

    constraint: Constraint
    figure: int
    bound: int


@dataclass(frozen=True, slots=True)
class HostBitsFault(Fault):
    """The network read has a bit set past its prefix, of ``prefix_length`` bits."""

    prefix_length: int


Found = Any
"""What a judgement answers: the format's own record of the range read, or a ``Fail`` or a
``Fault`` that refuses it."""


def is_fault(found: object) -> bool:
    """Whether a judgement refused the range."""
    return isinstance(found, Fail | Fault)


def check_str(text: object) -> None:
    """A ``TypeError`` where the text to write as given is no ``str``."""
    if not real(text, str):
        raise TypeError(f"the text must be a str, not {type(text).__name__}")


def check_refusal(name: str, given: object, methods: tuple[str, ...]) -> None:
    """A ``TypeError`` where a refusal lacks a method that its protocol names."""
    for method in methods:
        if not callable(getattr(given, method, None)):
            raise TypeError(f"{name} has no method {method}, which a refusal answers")


def made[T](answer: T) -> T:
    """What a value function answered, or a ``TypeError`` where it answered None."""
    if answer is None:
        raise TypeError("the value function answered None, which no read answers")
    return answer


def figure(name: str, given: object) -> int:
    """A part given to a write that is a number: a plain ``int``, which a ``bool`` is not."""
    if not real(given, int) or real(given, bool):
        raise TypeError(f"{name} must be an int, not {type(given).__name__}")
    return int.__index__(given)


def flag(name: str, given: object) -> bool:
    """An option that is a ``bool``, false where it is unset, None, as 1.0.0 reads it: every
    boolean option is off when unset, and off is the standard's reading."""
    if given is None:
        return False
    if not real(given, bool):
        raise TypeError(f"{name} must be a bool, not {type(given).__name__}")
    return bool(given)


class Format:
    """
    What every format does the same: the range of a read, its length, the faults of a read and of
    a write, and immutability, equality, ``repr`` and pickle by the options a format holds.
    """

    __slots__ = ()

    _read_refusal: Any
    _write_refusal: Any
    # The refusals the library makes, which a format's constructor gives where none is given.
    _library: ClassVar[tuple[Any, Any]]
    # Whether a read takes octets as well as a ``str``.
    _reads_octets: ClassVar[bool] = True
    # Whether a syntax refusal is handed one more argument, last: the reason of the host's own
    # refusal, which a scan's fault holds as its cause, or None.
    _hands_host: ClassVar[bool] = False

    def _lengths(self) -> tuple[int, int] | None:
        """The least and the most code points of a text, or None where no length is judged."""
        return None

    def _scan(self, piece: str) -> Found:
        """What the whole of ``piece`` is, judged by every option, or the fault that refuses it.
        An index of a fault is into ``piece``."""
        raise NotImplementedError

    def _judge(
        self, text: str | Octets, pos: int, endpos: int
    ) -> tuple[Found, int, int, str | None]:
        """
        What the range of ``text`` is, or its fault; the range; and the range as a plain ``str``,
        where it is read. A length is judged before any character of the range is read, a least
        before a most, and copies none of it.
        """
        if not issubclass(type(text), str):
            if not self._reads_octets or not is_octets(text):
                wanted = (
                    "a str, bytes, a bytearray or a memoryview" if self._reads_octets else "a str"
                )
                raise TypeError(f"the text must be {wanted}, not {type(text).__name__}")
            view = byte_view(text)
            try:
                return self._judge_octets(view, pos, endpos)
            finally:
                view.release()
        plain: str = text  # type: ignore[assignment]  # a str, told by its own type above
        start, end = span(plain, pos, endpos)
        bounds = self._lengths()
        if bounds is not None:
            least, most = bounds
            if is_shorter_than(plain, start, end, least):
                return LengthFault("MIN_LENGTH", least), start, end, None
            if is_longer_than(plain, start, end, most):
                return LengthFault("MAX_LENGTH", most), start, end, None
        piece = part(plain, start, end)
        found = self._scan(piece)
        if isinstance(found, Fail):
            return moved(found, start), start, end, None
        if isinstance(found, ConstraintFault) and found.handed:
            return moved_handed(found, start), start, end, None
        return found, start, end, None if is_fault(found) else piece

    def _judge_octets(
        self, view: memoryview, pos: int, endpos: int
    ) -> tuple[Found, int, int, str | None]:
        """
        As ``_judge``, of octets, whose range counts octets. The range is decoded once, and only
        once its size is within four times the most: a code point is one octet to four, and a
        maximal subpart one to three, so the size alone settles a range of fewer octets than the
        least or of more than four times the most. An index of a fault is left in code points of
        the range, and only a refusal finds where it is among the octets.
        """
        start, end = octet_span(view, pos, endpos)
        bounds = self._lengths()
        if bounds is not None:
            least, most = bounds
            if end - start < least:
                return LengthFault("MIN_LENGTH", least), start, end, None
            if end - start > 4 * most:
                return LengthFault("MAX_LENGTH", most), start, end, None
        piece = decoded(view, start, end)
        if bounds is not None:
            if len(piece) < least:
                return LengthFault("MIN_LENGTH", least), start, end, None
            if len(piece) > most:
                return LengthFault("MAX_LENGTH", most), start, end, None
        found = self._scan(piece)
        return found, start, end, None if is_fault(found) else piece

    def _read(self, text: str | Octets, pos: int, endpos: int) -> Found:
        """What the range is, or the exception the read refusal answers, raised here, outside any
        ``except`` block, so that no ``__context__`` holds the text."""
        found, start, end, _ = self._judge(text, pos, endpos)
        if is_fault(found):
            raise self._refused(text, start, end, found)
        return found

    def _try(self, text: str | Octets, pos: int, endpos: int) -> Found:
        """What the range is, or None, with no exception made and no refusal called."""
        found = self._judge(text, pos, endpos)[0]
        return None if is_fault(found) else found

    def _read_str(self, text: str | Octets, pos: int, endpos: int) -> str:
        found, start, end, piece = self._judge(text, pos, endpos)
        if piece is None:
            raise self._refused(text, start, end, found)
        return piece

    def _try_read_str(self, text: str | Octets, pos: int, endpos: int) -> str | None:
        return self._judge(text, pos, endpos)[3]

    def _is_valid(self, text: str | Octets, pos: int, endpos: int) -> bool:
        return not is_fault(self._judge(text, pos, endpos)[0])

    def _refused(self, text: Any, start: int, end: int, fault: Any) -> Exception:
        """What the read refusal answers for the fault of the range of ``text``."""
        refusal = self._read_refusal
        if not issubclass(type(text), str):
            fault = _in_octets(text, start, end, fault)
        if isinstance(fault, Fail):
            if self._hands_host:
                return refusal.syntax(  # type: ignore[no-any-return]
                    text, start, end, self, fault.reason, fault.index, fault.cause
                )
            return refusal.syntax(text, start, end, self, fault.reason, fault.index)  # type: ignore[no-any-return]
        if isinstance(fault, LengthFault):
            count = _count(text, start, end)
            return refusal.length(text, start, end, self, fault.constraint, count, fault.bound)  # type: ignore[no-any-return]
        if isinstance(fault, BoundFault):
            return refusal.bound(  # type: ignore[no-any-return]
                text, start, end, self, fault.constraint, fault.figure, fault.bound
            )
        if isinstance(fault, HostBitsFault):
            return refusal.host_bits(text, start, end, self, fault.prefix_length)  # type: ignore[no-any-return]
        return refusal.constraint(text, start, end, self, fault.constraint, *fault.handed)  # type: ignore[no-any-return]

    # The writes.

    def _written(self, text: str) -> str:
        """
        The text, where the format's read reads it whole, or the exception the write refusal
        answers: handed the text, or, for a length, no text. A syntax refusal is handed the index
        the read of the text gives, whether the text is the caller's or the library's writing of
        a value.
        """
        found, _, _, piece = self._judge(text, 0, END)
        if piece is not None:
            return piece
        refusal = self._write_refusal
        if isinstance(found, Fail):
            if self._hands_host:
                raise refusal.syntax(text, self, found.reason, found.index, found.cause)
            raise refusal.syntax(text, self, found.reason, found.index)
        if isinstance(found, LengthFault):
            raise refusal.length(self, found.constraint, code_point_length(text), found.bound)
        if isinstance(found, BoundFault):
            raise refusal.bound(text, self, found.constraint, found.figure, found.bound)
        if isinstance(found, HostBitsFault):
            raise refusal.host_bits(text, self, found.prefix_length)
        raise refusal.constraint(text, self, found.constraint, *found.handed)

    def _is_written(self, text: str) -> bool:
        """Whether ``_written`` writes the text."""
        return self._judge(text, 0, END)[3] is not None

    def _write_str(self, text: str) -> str:
        check_str(text)
        return self._written(text)

    def _is_writable_str(self, text: str) -> bool:
        check_str(text)
        return self._is_written(text)

    def _unwritable(self, reason: InternetTextReason) -> Exception:
        return self._write_refusal.unwritable(self, reason)  # type: ignore[no-any-return]

    # What every format is.

    def _key(self) -> tuple[object, ...]:
        """The options as the format holds them, and its refusals, which equality reads."""
        raise NotImplementedError

    def _given(self) -> dict[str, Any]:
        """The options that the constructor is given again, by name, where they are set."""
        raise NotImplementedError

    def _refusals_given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        reading, writing = type(self)._library
        if self._read_refusal is not reading:
            given["read_refusal"] = self._read_refusal
        if self._write_refusal is not writing:
            given["write_refusal"] = self._write_refusal
        return given

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash((type(self), *self._key()))

    def __repr__(self) -> str:
        if not self._is_made():
            # A constructor that refused leaves the object half made in its frame, where a
            # traceback that shows its locals asks for its repr.
            return f"<{type(self).__name__}, not made>"
        options = ", ".join(f"{name}={value!r}" for name, value in self._given().items())
        return f"{type(self).__name__}({options})"

    def _is_made(self) -> bool:
        """Whether the constructor set every field, as it does or raises before it sets one."""
        return all(
            hasattr(self, name)
            for kind in type(self).__mro__
            for name in vars(kind).get("__slots__", ())
        )

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(f"a {type(self).__name__} does not change")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"a {type(self).__name__} does not change")

    def __reduce__(self) -> tuple[Any, ...]:
        return partial(type(self), **self._given()), ()


def _in_octets(octets: Octets, start: int, end: int, fault: Any) -> Any:
    """
    The fault of a range of octets with its index, in code points of the range, moved to the
    octets: the range is decoded again, since only a refusal asks where.
    """
    if isinstance(fault, Fail):
        at = fault.index
    elif isinstance(fault, ConstraintFault) and fault.handed:
        at = fault.handed[0]
    else:
        return fault
    if at is None:
        return fault
    view = byte_view(octets)
    try:
        moved_to = octet_index(view, start, end, at)
    finally:
        view.release()
    if isinstance(fault, Fail):
        return Fail(fault.reason, moved_to, fault.cause)
    return ConstraintFault(fault.constraint, (moved_to, *fault.handed[1:]))


def _count(text: str | Octets, start: int, end: int) -> int:
    """The code points of the range, a maximal subpart of octets counting one."""
    if issubclass(type(text), str):
        return code_point_length(text, start, end)
    view = byte_view(cast(Octets, text))
    try:
        return code_point_length(view, start, end)
    finally:
        view.release()


def set_fields(fmt: object, **values: object) -> None:
    """Sets each field of a format once, as it is made."""
    for name, value in values.items():
        object.__setattr__(fmt, name, value)


def refusals(
    kind: type[Format],
    read_refusal: object,
    write_refusal: object,
    reads: tuple[str, ...],
    writes: tuple[str, ...],
) -> tuple[Any, Any]:
    """The two refusals of a format: the ones given, or the library's, each with its methods."""
    library = kind._library
    reading = library[0] if read_refusal is None else read_refusal
    writing = library[1] if write_refusal is None else write_refusal
    check_refusal("read_refusal", reading, reads)
    check_refusal("write_refusal", writing, writes)
    return reading, writing


def moved(fail: Fail, start: int) -> Fail:
    """A scan's fault with its index moved from the piece read to the text it was given."""
    if fail.index is None or start == 0:
        return fail
    return Fail(fail.reason, fail.index + start, fail.cause)


def moved_handed(fault: ConstraintFault, start: int) -> ConstraintFault:
    """A constraint's fault whose first handed figure, an index into the piece, or None, is moved
    to the text it was given."""
    first, *rest = fault.handed
    if first is None or start == 0:
        return fault
    return ConstraintFault(fault.constraint, (first + start, *rest))


class LibraryReadRefusal:
    """
    The library's refusal of a read: it answers the format's own errors, and holds nothing of what
    it is handed. ``owner`` is the name of the format that holds it, for ``repr`` and pickle.
    """

    __slots__ = ("_constraint", "_owner", "_syntax")

    _syntax: type[InternetSyntaxError[Any]]
    _constraint: type[InternetConstraintError] | None
    _owner: str

    def __init__(
        self,
        owner: str,
        syntax: type[InternetSyntaxError[Any]],
        constraint: type[InternetConstraintError] | None,
    ) -> None:
        object.__setattr__(self, "_owner", owner)
        object.__setattr__(self, "_syntax", syntax)
        object.__setattr__(self, "_constraint", constraint)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a refusal of the library does not change")

    def _error(self, reason: str, index: int | None) -> Exception:
        return self._syntax(message_of(self._syntax, reason, index), reason, index)

    def _broken(
        self, constraint: Constraint, bound: int | None = None, count: int | None = None
    ) -> Exception:
        if self._constraint is None:
            raise AssertionError("a format with no constraint refused for one")
        return constraint_of(self._constraint, constraint, bound, count)

    def syntax(
        self, text: object, pos: int, endpos: int, fmt: object, reason: Any, index: Any, /
    ) -> Exception:
        return self._error(reason, index)

    def constraint(
        self, text: object, pos: int, endpos: int, fmt: object, constraint: Any, /, *handed: Any
    ) -> Exception:
        return self._broken(constraint)

    def length(
        self,
        text: object,
        pos: int,
        endpos: int,
        fmt: object,
        constraint: Any,
        count: int,
        bound: int,
        /,
    ) -> Exception:
        return self._broken(constraint, bound, count)

    def bound(
        self,
        text: object,
        pos: int,
        endpos: int,
        fmt: object,
        constraint: Any,
        found: int,
        bound: int,
        /,
    ) -> Exception:
        # The format's figure alone: the one found is of the text.
        return self._broken(constraint, bound)

    def host_bits(
        self, text: object, pos: int, endpos: int, fmt: object, prefix_length: int, /
    ) -> Exception:
        return self._broken("ZERO_HOST_BITS")

    def __repr__(self) -> str:
        return f"{self._owner}.DEFAULT_READ_REFUSAL"

    def __reduce__(self) -> tuple[Any, ...]:
        return library_refusal, (self._owner, "DEFAULT_READ_REFUSAL")


class LibraryWriteRefusal:
    """
    The library's refusal of a write: what its refusal of a read answers for the same text, and an
    ``InternetTextError`` for a value that no text spells. It holds nothing of what it is handed.
    """

    __slots__ = ("_owner", "_read")

    _read: LibraryReadRefusal
    _owner: str

    def __init__(self, owner: str, read: LibraryReadRefusal) -> None:
        object.__setattr__(self, "_owner", owner)
        object.__setattr__(self, "_read", read)

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError("a refusal of the library does not change")

    def syntax(self, text: Any, fmt: object, reason: Any, index: Any, /) -> Exception:
        return self._read.syntax(text, 0, END, fmt, reason, index)

    def constraint(self, text: Any, fmt: object, constraint: Any, /, *handed: Any) -> Exception:
        return self._read._broken(constraint)

    def length(self, fmt: object, constraint: Any, count: int, bound: int, /) -> Exception:
        return self._read._broken(constraint, bound, count)

    def bound(
        self, text: Any, fmt: object, constraint: Any, found: int, bound: int, /
    ) -> Exception:
        return self._read._broken(constraint, bound)

    def host_bits(self, text: Any, fmt: object, prefix_length: int, /) -> Exception:
        return self._read._broken("ZERO_HOST_BITS")

    def unwritable(self, fmt: object, reason: Any, /) -> Exception:
        return unwritable_of(reason)

    def __repr__(self) -> str:
        return f"{self._owner}.DEFAULT_WRITE_REFUSAL"

    def __reduce__(self) -> tuple[Any, ...]:
        return library_refusal, (self._owner, "DEFAULT_WRITE_REFUSAL")


def library_refusal(owner: str, name: str) -> Any:
    """A refusal of the library, by its format's name and its attribute: what one pickles to."""
    from ltr8 import internet

    return getattr(getattr(internet, owner), name)


def library(
    kind: type[Format],
    syntax: type[InternetSyntaxError[Any]],
    constraint: type[InternetConstraintError] | None,
    reading: LibraryReadRefusal | None = None,
    writing: type[LibraryWriteRefusal] = LibraryWriteRefusal,
) -> None:
    """Gives a format the library's two refusals, as its defaults and as its two attributes."""
    read = LibraryReadRefusal(kind.__name__, syntax, constraint) if reading is None else reading
    write = writing(kind.__name__, read)
    kind._library = (read, write)
    type.__setattr__(kind, "DEFAULT_READ_REFUSAL", read)
    type.__setattr__(kind, "DEFAULT_WRITE_REFUSAL", write)
