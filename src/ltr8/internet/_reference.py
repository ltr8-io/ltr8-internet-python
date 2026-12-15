"""
A URI or IRI reference: the value, and the parsers that hold a text to a length, to schemes, and to
having a scheme and a fragment. No type of the host holds one exactly: ``SplitResult`` holds an
empty query or fragment as none, so it does not write ``//h/p?#`` back as it was.
"""

from collections.abc import Iterable
from types import MappingProxyType
from typing import Any, ClassVar, final

from ._errors import (
    Constraint,
    Fail,
    IriConstraintError,
    IriSyntaxError,
    constraint_of,
)
from ._frozen import Frozen, Parser, flag, lengths, no_subclass
from ._scan_reference import Parts, scan_reference
from ._text import WHOLE, read_limited

DEFAULT_MAX_LENGTH = 8192
UPPER_BOUND = 65536

_LOWER = MappingProxyType({code: code + 32 for code in range(65, 91)})


def _fold(scheme: str) -> str:
    """A scheme with the ASCII letters folded to lower case and nothing else: U+017F is no ``s``."""
    return scheme.translate(_LOWER)


@final
class Iri(Frozen):
    """
    A URI or IRI reference as it was read: each component is the substring that the text holds,
    and an empty one is not an absent one. Nothing is resolved, normalised, case-folded or
    percent-decoded. It is immutable and hashable, and equal by its text. A reference is made by
    ``parse_uri``, ``parse_iri`` and the parsers, and by nothing else.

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
        raise TypeError("an Iri is made by parse_uri, parse_iri and a parser, and by nothing else")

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


def parse_uri(text: str, /, pos: int = 0, endpos: int = WHOLE) -> Iri:
    """
    Reads a URI reference by RFC 3986 Appendix A's ``URI-reference``, of at most 8,192 octets of
    UTF-8. A character beyond ASCII is refused first, wherever it is.

    Raises:
        IriSyntaxError: if the text is none.
        IriConstraintError: if the text is of more than 8,192 octets.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _URI.parse(text, pos, endpos)


def parse_iri(text: str, /, pos: int = 0, endpos: int = WHOLE) -> Iri:
    """
    Reads an IRI reference by RFC 3987 section 2.2's ``IRI-reference``, of at most 8,192 octets of
    UTF-8. RFC 3987 section 4's bidirectional rules are not checked.

    Raises:
        IriSyntaxError: if the text is none.
        IriConstraintError: if the text is of more than 8,192 octets.
        TypeError: if the text is not a ``str`` or a position is no ``int``.
    """
    return _IRI.parse(text, pos, endpos)


def try_parse_uri(text: str, /, pos: int = 0, endpos: int = WHOLE) -> Iri | None:
    """As ``parse_uri``, with None in place of a refusal."""
    return _URI.try_parse(text, pos, endpos)


def try_parse_iri(text: str, /, pos: int = 0, endpos: int = WHOLE) -> Iri | None:
    """As ``parse_iri``, with None in place of a refusal."""
    return _IRI.try_parse(text, pos, endpos)


def is_uri(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_uri`` reads the text, or the part of it."""
    return _URI.is_valid(text, pos, endpos)


def is_iri(text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
    """Whether ``parse_iri`` reads the text, or the part of it."""
    return _IRI.is_valid(text, pos, endpos)


def _schemes(given: object) -> tuple[str, ...] | None:
    if given is None:
        return None
    if isinstance(given, str | bytes) or not isinstance(given, Iterable):
        raise TypeError(f"schemes must be an iterable of str, not {type(given).__name__}")
    found: set[str] = set()
    for scheme in given:
        if not isinstance(scheme, str):
            raise TypeError(f"schemes holds a {type(scheme).__name__}, and no str")
        found.add(_fold(str.__getitem__(scheme, slice(None))))
    if not found:
        raise ValueError("schemes is empty, and admits nothing")
    return tuple(sorted(found))


class _ReferenceParser(Parser[Iri]):
    """What the two parsers of a reference share: the options, the read and the judgement."""

    __slots__ = ("_fragment", "_least", "_most", "_relative", "_schemes")

    _iri: ClassVar[bool]
    _least: int
    _most: int
    _schemes: tuple[str, ...] | None
    _relative: bool
    _fragment: bool

    def __init__(
        self,
        *,
        min_length: int | None = None,
        max_length: int | None = None,
        schemes: Iterable[str] | None = None,
        allow_relative: bool | None = None,
        allow_fragment: bool | None = None,
    ) -> None:
        least, most = lengths(min_length, max_length, DEFAULT_MAX_LENGTH, UPPER_BOUND, floor=0)
        object.__setattr__(self, "_least", least)
        object.__setattr__(self, "_most", most)
        object.__setattr__(self, "_schemes", _schemes(schemes))
        object.__setattr__(self, "_relative", flag("allow_relative", allow_relative, True))
        object.__setattr__(self, "_fragment", flag("allow_fragment", allow_fragment, True))

    @property
    def min_length(self) -> int:
        """The fewest octets of the text, 0 where none is set."""
        return self._least

    @property
    def max_length(self) -> int:
        """The most octets of the text, 8,192 where none is set, 65,536 at the most."""
        return self._most

    @property
    def schemes(self) -> tuple[str, ...] | None:
        """The schemes admitted in lower case, sorted and without repeats, or None."""
        return self._schemes

    @property
    def allow_relative(self) -> bool:
        """Whether a reference with no scheme is admitted, true where not set."""
        return self._relative

    @property
    def allow_fragment(self) -> bool:
        """Whether a reference with a fragment is admitted, true where not set."""
        return self._fragment

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> Iri:
        return read_limited(
            text,
            pos,
            endpos,
            (self._least, self._most),
            self._scan,
            IriSyntaxError,
            IriConstraintError,
        )

    def _scan(self, s: str) -> Iri | Fail:
        parts = scan_reference(s, iri=self._iri)
        if isinstance(parts, Fail):
            return parts
        broken = self._broken(parts)
        if broken is not None:
            raise constraint_of(IriConstraintError, broken)
        return Iri._make(s, parts)

    def violation(self, reference: Iri, /) -> Constraint | None:
        """
        The option that the reference breaks, the first of ``'ALLOW_RELATIVE'``, ``'SCHEMES'`` and
        ``'ALLOW_FRAGMENT'``, or None. A length is of a text, and no reference is judged for it.

        Raises:
            TypeError: if the argument is no ``Iri``.
        """
        if not isinstance(reference, Iri):
            raise TypeError(f"an Iri is wanted, not a {type(reference).__name__}")
        return self._broken(reference._parts)

    def _broken(self, parts: Parts) -> Constraint | None:
        if not self._relative and parts.scheme is None:
            return "ALLOW_RELATIVE"
        if self._schemes is not None and (
            parts.scheme is None or _fold(parts.scheme) not in self._schemes
        ):
            return "SCHEMES"
        if not self._fragment and parts.fragment is not None:
            return "ALLOW_FRAGMENT"
        return None

    def _key(self) -> tuple[Any, ...]:
        return (self._least, self._most, self._schemes, self._relative, self._fragment)

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._least != 0:
            given["min_length"] = self._least
        if self._most != DEFAULT_MAX_LENGTH:
            given["max_length"] = self._most
        if self._schemes is not None:
            given["schemes"] = self._schemes
        if not self._relative:
            given["allow_relative"] = False
        if not self._fragment:
            given["allow_fragment"] = False
        return given


@final
class UriParser(_ReferenceParser):
    """
    Reads a URI reference as ``parse_uri`` does, with options. It is immutable, so it may be shared
    between threads. Two parsers made of the same options, once resolved, are equal: ``schemes`` is
    held in lower case, sorted and without repeats, so that ``["b", "a"]`` and ``["A", "a", "b"]``
    make one parser, and an option given what unset is is no option.

    ``min_length`` and ``max_length`` count the octets of the text's UTF-8, are judged before any
    character is read, and make a refusal that holds no index. ``max_length`` is 8,192 where it is
    not set, and 65,536 at the most. ``schemes`` admits a reference whose scheme is one of them,
    compared with ASCII's letters folded and nothing else, so that U+017F is no ``s``.
    ``allow_relative=False`` refuses a reference with no scheme, and ``allow_fragment=False`` one
    with no fragment, as the option's name is read by the hub's contract.

    Args:
        min_length: The fewest octets of the text, or None.
        max_length: The most octets of the text, or None.
        schemes: The schemes admitted, a list of ``str`` but not one ``str``, or None.
        allow_relative: Whether a reference with no scheme is admitted, or None for true.
        allow_fragment: Whether a reference with a fragment is admitted, or None for true.

    Raises:
        TypeError: if an option is of the wrong type.
        ValueError: if a length is below 0 or ``max_length`` above 65,536, ``min_length`` is above
            ``max_length`` set or by default, or ``schemes`` is empty.
    """

    __slots__ = ()
    _iri = False

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)


@final
class IriParser(_ReferenceParser):
    """
    Reads an IRI reference as ``parse_iri`` does, with the options that ``UriParser`` has.

    Args:
        min_length: The fewest octets of the text, or None.
        max_length: The most octets of the text, or None.
        schemes: The schemes admitted, a list of ``str`` but not one ``str``, or None.
        allow_relative: Whether a reference with no scheme is admitted, or None for true.
        allow_fragment: Whether a reference with a fragment is admitted, or None for true.

    Raises:
        TypeError: if an option is of the wrong type.
        ValueError: if a length is below 0 or ``max_length`` above 65,536, ``min_length`` is above
            ``max_length`` set or by default, or ``schemes`` is empty.
    """

    __slots__ = ()
    _iri = True

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)


_URI = UriParser()
_IRI = IriParser()
