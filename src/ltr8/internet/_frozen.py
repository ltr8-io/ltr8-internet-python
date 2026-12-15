"""What every parser and value of the library shares: it does not change, and is not subclassed."""

from functools import partial
from operator import index
from typing import Any

from ._errors import InternetError
from ._text import WHOLE


def no_subclass(cls: type) -> None:
    """Raises the ``TypeError`` of a class that the library alone makes or extends."""
    # ``@final`` binds a type checker alone: a subclass could change what a judgement reads, or
    # make a value that no read could.
    raise TypeError(f"a {cls.__name__} cannot be subclassed")


class Frozen:
    """A class whose instances do not change once made: each field is set by ``object``."""

    __slots__ = ()

    def __setattr__(self, name: str, value: object) -> None:
        raise AttributeError(f"a {type(self).__name__} does not change")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"a {type(self).__name__} does not change")


def whole(name: str, given: object) -> int | None:
    """An option that is an integer, or None where it is unset."""
    if given is None:
        return None
    # A bool is an int in Python, and no number of octets, digits or bits.
    if not isinstance(given, int) or isinstance(given, bool):
        raise TypeError(f"{name} must be an int, not {type(given).__name__}")
    # A plain int, made before it is compared: an ``int`` subclass may compare as it likes, and an
    # ``IntEnum`` would otherwise be shown and pickled as itself.
    return index(given)


def flag(name: str, given: object, default: bool) -> bool:
    """An option that is a bool, at ``default`` where it is unset."""
    if given is None:
        return default
    if not isinstance(given, bool):
        raise TypeError(f"{name} must be a bool, not {type(given).__name__}")
    return bool(given)


def lengths(
    min_length: object, max_length: object, default: int, upper: int, *, floor: int
) -> tuple[int, int]:
    """The least and the most, each at what unset is, once the options are judged."""
    least = whole("min_length", min_length)
    most = whole("max_length", max_length)
    if least is not None and least < 0:
        raise ValueError("min_length is below 0")
    if most is not None and most < floor:
        raise ValueError(f"max_length is below {floor}")
    if most is not None and most > upper:
        raise ValueError(f"max_length is above {upper}, the upper bound")
    resolved = default if most is None else most
    if least is not None and least > resolved:
        raise ValueError("min_length is above max_length, set or by default")
    return 0 if least is None else least, resolved


class Parser[V](Frozen):
    """
    What every parser has: the reads of the one it is, ``try_parse`` and ``is_valid`` of its
    ``parse``, equality and a hash of its resolved options, a ``repr`` and a pickle of the options
    that differ from what unset is.
    """

    __slots__ = ()

    def _key(self) -> tuple[Any, ...]:
        """The options as the library holds them, which equality and the hash read."""
        raise NotImplementedError

    def _given(self) -> dict[str, Any]:
        """The options that the constructor is given again, by name, where they are set."""
        raise NotImplementedError

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> V:
        raise NotImplementedError

    def try_parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> V | None:
        """As ``parse``, with None in place of a refusal. A wrong type still raises."""
        try:
            return self.parse(text, pos, endpos)
        except InternetError:
            return None

    def is_valid(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
        """Whether ``parse`` reads the text, or the part of it, without a refusal."""
        return self.try_parse(text, pos, endpos) is not None

    def __eq__(self, other: object) -> bool:
        if type(other) is not type(self):
            return NotImplemented
        return bool(self._key() == other._key())

    def __hash__(self) -> int:
        return hash((type(self), self._key()))

    def __repr__(self) -> str:
        given = ", ".join(f"{name}={value!r}" for name, value in self._given().items())
        return f"{type(self).__name__}({given})"

    def __reduce__(self) -> tuple[Any, ...]:
        return partial(type(self), **self._given()), ()
