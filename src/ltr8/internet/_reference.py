"""
A URI or IRI reference, the value that ``IriFormat`` reads, and its options' schemes. No type of
the host holds one exactly: ``SplitResult`` holds an empty query or fragment as none, so it does
not write ``//h/p?#`` back as it was.
"""

from collections.abc import Iterable
from types import MappingProxyType
from typing import Any, cast, final

from ._errors import Fail
from ._frozen import Frozen, no_subclass, real
from ._scan_reference import Parts, scan_reference

DEFAULT_MAX_LENGTH = 8192
UPPER_BOUND = 65536

_LOWER = MappingProxyType({code: code + 32 for code in range(65, 91)})


def fold(scheme: str) -> str:
    """A scheme with the ASCII letters folded to lower case and nothing else: U+017F is no ``s``."""
    return scheme.translate(_LOWER)


@final
class Iri(Frozen):
    """
    A URI or IRI reference as it was read: each component is the substring that the text holds,
    and an empty one is not an absent one. Nothing is resolved, normalised, case-folded or
    percent-decoded. It is immutable and hashable, and equal by its text. A reference is made by
    the reads of ``IriFormat``, and by nothing else.

    Attributes:
        scheme: The scheme as written, or None.
        userinfo: The text before the ``@`` of the authority, or None.
        host: The host as written, an IP literal without its brackets, or None where there is no
            authority.
        host_kind: ``'reg-name'``, ``'ipv4'``, ``'ipv6'`` or ``'ip-future'``, or None where there is
            no host. A host that is an ``IPv4address`` is ``'ipv4'``, and any other is registered.
        port: The digits of the port, which may be empty, or None.
        path: The path, which is always there and may be empty.
        query: The text after the ``?``, or None.
        fragment: The text after the ``#``, or None.
    """

    __slots__ = ("_parts", "_text")

    _text: str
    _parts: Parts

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("an Iri is made by a read of a format, and by nothing else")

    @classmethod
    def _make(cls, text: str, parts: Parts) -> "Iri":
        made = object.__new__(cls)
        object.__setattr__(made, "_text", text)
        object.__setattr__(made, "_parts", parts)
        return made

    @property
    def scheme(self) -> str | None:
        """The scheme as written, or None."""
        return self._parts.scheme

    @property
    def userinfo(self) -> str | None:
        """The text before the ``@`` of the authority, or None."""
        return self._parts.userinfo

    @property
    def host(self) -> str | None:
        """The host as written, an IP literal without its brackets, or None."""
        return self._parts.host

    @property
    def host_kind(self) -> str | None:
        """``'reg-name'``, ``'ipv4'``, ``'ipv6'`` or ``'ip-future'``, or None."""
        return self._parts.host_kind

    @property
    def port(self) -> str | None:
        """The digits of the port, which may be empty, or None."""
        return self._parts.port

    @property
    def path(self) -> str:
        """The path, which may be empty."""
        return self._parts.path

    @property
    def query(self) -> str | None:
        """The text after the ``?``, or None."""
        return self._parts.query

    @property
    def fragment(self) -> str | None:
        """The text after the ``#``, or None."""
        return self._parts.fragment

    @property
    def is_relative(self) -> bool:
        """Whether the reference has no scheme."""
        return self._parts.scheme is None

    def __str__(self) -> str:
        return self._text

    def __repr__(self) -> str:
        return f"Iri({self._text!a})"

    def __eq__(self, other: object) -> bool:
        if type(other) is not Iri:
            return NotImplemented
        return self._text == other._text

    def __hash__(self) -> int:
        return hash((Iri, self._text))

    def __reduce__(self) -> tuple[Any, ...]:
        return _remake, (self._text,)


def _remake(text: str) -> Iri:
    """A pickle's reference, read again under the IRI grammar with no limit but the grammar's."""
    parts = scan_reference(text, iri=True)
    if isinstance(parts, Fail):
        raise ValueError("the pickle holds no IRI reference")
    return Iri._make(text, parts)


def schemes_option(given: object) -> tuple[str, ...] | None:
    if given is None:
        return None
    kind = type(given)
    if issubclass(kind, str | bytes) or not issubclass(kind, Iterable):
        raise TypeError(f"schemes must be an iterable of str, not {type(given).__name__}")
    found: set[str] = set()
    for scheme in cast(Iterable[object], given):
        if not real(scheme, str):
            raise TypeError(f"schemes holds a {type(scheme).__name__}, and no str")
        found.add(fold(str.__getitem__(scheme, slice(None))))
    if not found:
        raise ValueError("schemes is empty, and admits nothing")
    return tuple(sorted(found))
