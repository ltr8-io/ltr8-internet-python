"""What every value of the library shares: it does not change, and is not subclassed; and the
checks of a figure and of two lengths that a format's options are held to."""

from operator import index
from typing import TypeGuard


def real[T](given: object, kind: type[T]) -> TypeGuard[T]:
    """
    Whether ``given`` is of ``kind`` by its own type. ``isinstance`` believes an object's
    ``__class__``, which can claim any class, so a caller's object is never told by it.
    """
    return issubclass(type(given), kind)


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
    if not real(given, int) or real(given, bool):
        raise TypeError(f"{name} must be an int, not {type(given).__name__}")
    # A plain int, made before it is compared: an ``int`` subclass may compare as it likes, and an
    # ``IntEnum`` would otherwise be shown and pickled as itself.
    return index(given)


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
