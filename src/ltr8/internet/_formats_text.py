"""
The formats of a mailbox, a URI or IRI reference, and a URI Template: each reads its text, held to
a length in code points, to the library's value or to what the caller's value function makes of
its parts, and writes it, under one set of options.
"""

from collections.abc import Callable, Iterable
from typing import Any, ClassVar, Literal, Protocol, final

from ._errors import (
    Constraint,
    Fail,
    IriConstraintError,
    IriReason,
    IriSyntaxError,
    MailboxConstraintError,
    MailboxReason,
    MailboxSyntaxError,
    UriTemplateConstraintError,
    UriTemplateReason,
    UriTemplateSyntaxError,
)
from ._format import (
    END,
    BoundFault,
    ConstraintFault,
    Format,
    Found,
    flag,
    library,
    made,
    refusals,
    set_fields,
)
from ._frozen import lengths, no_subclass, real, whole
from ._mailbox import DEFAULT_MAX_LENGTH as MAILBOX_DEFAULT
from ._mailbox import UPPER_BOUND as MAILBOX_UPPER
from ._mailbox import Mailbox
from ._octets import Octets
from ._reference import DEFAULT_MAX_LENGTH as REFERENCE_DEFAULT
from ._reference import UPPER_BOUND as REFERENCE_UPPER
from ._reference import Iri, fold, schemes_option
from ._scan_mailbox import Address, scan_mailbox
from ._scan_reference import Parts, scan_reference
from ._scan_template import Template, scan_template
from ._template import DEFAULT_MAX_LENGTH as TEMPLATE_DEFAULT
from ._template import UPPER_BOUND as TEMPLATE_UPPER
from ._template import UriTemplate

Grammar = Literal["iri", "uri"]
_GRAMMARS = ("iri", "uri")
_LEVELS = range(1, 5)


@final
class MailboxFormat(Format):
    """
    Reads a mailbox, RFC 5322's ``addr-spec`` as an SMTP mailbox, and writes one, under one set of
    options: a local part, a ``dot-atom-text`` or a quoted string of 64 octets at most, ``@``, and
    a domain, a host name of LDH labels or an address literal, of 255 octets at most. No comment or
    folding white space is read. It is written as read: nothing is folded.

    ``allow_dot_atom_domain`` reads the domain as any ``dot-atom-text``, and the whole text as
    one, of 1,024 code points at most by default and 8,192 at the most. ``allow_internationalized``
    admits a character beyond ASCII (RFC 6531). ``min_length`` and ``max_length`` are of the code
    points of the text, judged before any character is read, and are options of
    ``allow_dot_atom_domain`` alone.

    A read takes a ``str`` and ``pos`` and ``endpos``, as ``re.Pattern.match`` takes them.
    ``read`` answers a ``Mailbox``, ``read_value`` what the caller's value function makes of its
    local part and its domain, and ``read_str`` the text as given. A refused read raises what the
    format's ``read_refusal`` answers; a read whose name begins ``try_`` answers None in its
    place, and ``is_valid`` a ``bool``, and neither calls a refusal. The format is immutable, and
    two formats are equal where their options, once resolved, and their refusals are.

    Args:
        allow_dot_atom_domain: Whether the domain is any ``dot-atom-text``; not where the option
            is None or not given.
        allow_internationalized: Whether a character beyond ASCII is admitted; not where the
            option is None or not given.
        min_length: The fewest code points of the text, or None.
        max_length: The most code points of the text, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if an option is of the wrong type, or a refusal lacks a method it must have.
        ValueError: if a length is set without ``allow_dot_atom_domain``, is below 0,
            ``max_length`` is below 1 or above 8,192, or ``min_length`` is above ``max_length``.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "MailboxFormat",
            reason: MailboxReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no mailbox."""
            ...

        def length(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "MailboxFormat",
            constraint: Constraint,
            count: int,
            bound: int,
            /,
        ) -> Exception:
            """The range is of ``count`` code points, past ``bound``, the ``'MIN_LENGTH'`` or the
            ``'MAX_LENGTH'`` of the format."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value; a length is handed no
        text.
        """

        def syntax(
            self, text: str, fmt: "MailboxFormat", reason: MailboxReason, index: int, /
        ) -> Exception:
            """The text to write is no mailbox under the format's options."""
            ...

        def length(
            self, fmt: "MailboxFormat", constraint: Constraint, count: int, bound: int, /
        ) -> Exception:
            """The text to write is of ``count`` code points, past ``bound``."""
            ...

    STANDARD: ClassVar["MailboxFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``MailboxSyntaxError`` or a ``MailboxConstraintError``,
    which holds its ``bound``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text."""

    __slots__ = ("_dot", "_international", "_least", "_most", "_read_refusal", "_write_refusal")

    _dot: bool
    _international: bool
    _least: int
    _most: int

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        allow_dot_atom_domain: bool | None = None,
        allow_internationalized: bool | None = None,
        min_length: int | None = None,
        max_length: int | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        dot = flag("allow_dot_atom_domain", allow_dot_atom_domain)
        international = flag("allow_internationalized", allow_internationalized)
        given = (whole("min_length", min_length), whole("max_length", max_length))
        if not dot and given != (None, None):
            raise ValueError("min_length and max_length are options of allow_dot_atom_domain")
        least, most = lengths(min_length, max_length, MAILBOX_DEFAULT, MAILBOX_UPPER, floor=1)
        reading, writing = refusals(
            MailboxFormat, read_refusal, write_refusal, ("syntax", "length"), ("syntax", "length")
        )
        set_fields(
            self,
            _dot=dot,
            _international=international,
            _least=least,
            _most=most,
            _read_refusal=reading,
            _write_refusal=writing,
        )

    @property
    def allow_dot_atom_domain(self) -> bool:
        """Whether the domain is any ``dot-atom-text``."""
        return self._dot

    @property
    def allow_internationalized(self) -> bool:
        """Whether a character beyond ASCII is admitted."""
        return self._international

    @property
    def min_length(self) -> int:
        """The fewest code points of the text, 0 where none is set."""
        return self._least

    @property
    def max_length(self) -> int:
        """The most code points of the text, 1,024 where none is set."""
        return self._most

    def _lengths(self) -> tuple[int, int] | None:
        return (self._least, self._most) if self._dot else None

    def _scan(self, piece: str) -> Found:
        return scan_mailbox(piece, dot_atom_domain=self._dot, internationalized=self._international)

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> Mailbox:
        """
        The mailbox that the text, or the range of it, is, held to the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``MailboxSyntaxError`` or a ``MailboxConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return Mailbox._make(self._read(text, pos, endpos))

    def try_read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> Mailbox | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else Mailbox._make(found)

    def read_value[T](
        self, text: str | Octets, value: Callable[[str, str], T], /, pos: int = 0, endpos: int = END
    ) -> T:
        """
        What ``value`` makes of the mailbox, handed by position its local part and its domain as
        written. It is called once and only for a text read.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        found: Address = self._read(text, pos, endpos)
        return made(value(found.local_part, found.domain))

    def try_read_value[T](
        self, text: str | Octets, value: Callable[[str, str], T], /, pos: int = 0, endpos: int = END
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else made(value(found.local_part, found.domain))

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(mailbox: object) -> str:
        if not real(mailbox, Mailbox):
            raise TypeError(f"a Mailbox is wanted, not a {type(mailbox).__name__}")
        return str(mailbox)

    def write(self, mailbox: Mailbox, /) -> str:
        """
        The mailbox's text, which this format reads back to an equal mailbox, where its options
        admit it: a mailbox read under wider options may be refused.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text: its ``syntax`` or its ``length``.
            TypeError: if ``mailbox`` is no ``Mailbox``.
        """
        return self._written(self._text_of(mailbox))

    def is_writable(self, mailbox: Mailbox, /) -> bool:
        """Whether ``write`` writes the mailbox. A wrong type raises."""
        return self._is_written(self._text_of(mailbox))

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _key(self) -> tuple[object, ...]:
        return (
            self._dot,
            self._international,
            self._least,
            self._most,
            self._read_refusal,
            self._write_refusal,
        )

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._dot:
            given["allow_dot_atom_domain"] = True
            if self._least != 0:
                given["min_length"] = self._least
            if self._most != MAILBOX_DEFAULT:
                given["max_length"] = self._most
        if self._international:
            given["allow_internationalized"] = True
        return given | self._refusals_given()


def _parts_value[T](parts: Parts, value: Callable[..., T]) -> T:
    return made(
        value(
            parts.scheme,
            parts.userinfo,
            parts.host,
            parts.host_kind,
            parts.port,
            parts.path,
            parts.query,
            parts.fragment,
        )
    )


type IriValue[T] = Callable[
    [str | None, str | None, str | None, str | None, str | None, str, str | None, str | None], T
]
"""A value function of a reference: handed its eight components, as ``Iri`` names them."""


@final
class IriFormat(Format):
    """
    Reads a URI reference, RFC 3986's ``URI-reference``, or an IRI reference, RFC 3987's
    ``IRI-reference``, and writes one, under one set of options. Nothing is resolved, normalised,
    case-folded or percent-decoded, and a reference is written as read.

    ``grammar`` is ``'iri'``, RFC 3987's, or ``'uri'``, RFC 3986's, US-ASCII throughout.
    ``min_length`` and ``max_length`` count the code points of the text, are judged before any
    character is read, and make a refusal that holds no index; ``max_length`` is 8,192 where it
    is not set, and 65,536 at the most. ``refuse_relative`` and ``refuse_fragment`` narrow the
    grammar, and are refused at ``syntax``, each in its place in the read: ``refuse_relative``
    refuses a reference with no scheme, for ``'MISSING_SCHEME'`` at 0, once the delimiters are
    found and before every component, and under the ``'uri'`` grammar after ``'NON_ASCII'``;
    ``refuse_fragment`` refuses a reference with a fragment, an empty one among them, for
    ``'FRAGMENT'`` at its ``#``, after the query and before the fragment's characters. Then
    ``schemes`` is judged, which admits a reference whose scheme is one of them, compared with
    ASCII's letters folded and nothing else, so that U+017F is no ``s``.

    A read takes a ``str`` and ``pos`` and ``endpos``, as ``re.Pattern.match`` takes them.
    ``read`` answers an ``Iri``, ``read_value`` what the caller's value function makes of its
    eight components, and ``read_str`` the text as given. The format is immutable, and two formats
    are equal where their options, once resolved, and their refusals are: ``schemes`` is held in
    lower case, sorted and without repeats.

    Args:
        grammar: ``'iri'`` or ``'uri'``.
        min_length: The fewest code points of the text, or None.
        max_length: The most code points of the text, or None.
        schemes: The schemes admitted, a list of ``str`` but not one ``str``, or None.
        refuse_relative: Whether a reference with no scheme is refused. It is not where the
            option is None, ``False`` or not given.
        refuse_fragment: Whether a reference with a fragment is refused. It is not where the
            option is None, ``False`` or not given.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if an option is of the wrong type, or a refusal lacks a method it must have.
        ValueError: if ``grammar`` is neither of the two, a length is below 0 or ``max_length``
            above 65,536, ``min_length`` is above ``max_length`` set or by default, or
            ``schemes`` is empty.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "IriFormat",
            reason: IriReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no reference of the format's grammar, or one that ``refuse_relative``
            or ``refuse_fragment`` refuses."""
            ...

        def length(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "IriFormat",
            constraint: Constraint,
            count: int,
            bound: int,
            /,
        ) -> Exception:
            """The range is of ``count`` code points, past ``bound``, the ``'MIN_LENGTH'`` or the
            ``'MAX_LENGTH'`` of the format."""
            ...

        def constraint(
            self,
            text: str | Octets,
            pos: int,
            endpos: int,
            fmt: "IriFormat",
            constraint: Constraint,
            scheme_end: int | None,
            /,
        ) -> Exception:
            """The reference is one that ``'SCHEMES'`` refuses; its scheme ends at
            ``scheme_end``, an index into the text, or None where it has none."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value; a length is handed no
        text.
        """

        def syntax(
            self, text: str, fmt: "IriFormat", reason: IriReason, index: int, /
        ) -> Exception:
            """The text to write is no reference of the format's grammar, or one that
            ``refuse_relative`` or ``refuse_fragment`` refuses."""
            ...

        def length(
            self, fmt: "IriFormat", constraint: Constraint, count: int, bound: int, /
        ) -> Exception:
            """The text to write is of ``count`` code points, past ``bound``."""
            ...

        def constraint(
            self,
            text: str,
            fmt: "IriFormat",
            constraint: Constraint,
            scheme_end: int | None,
            /,
        ) -> Exception:
            """The reference is one that ``'SCHEMES'`` refuses."""
            ...

    STANDARD: ClassVar["IriFormat"]
    """The format of no option: RFC 3987's grammar, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: an ``IriSyntaxError`` or an ``IriConstraintError``,
    holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text."""

    __slots__ = (
        "_fragment",
        "_grammar",
        "_least",
        "_most",
        "_read_refusal",
        "_relative",
        "_schemes",
        "_write_refusal",
    )

    _grammar: Grammar
    _least: int
    _most: int
    _schemes: tuple[str, ...] | None
    _relative: bool
    _fragment: bool

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        grammar: Grammar = "iri",
        min_length: int | None = None,
        max_length: int | None = None,
        schemes: Iterable[str] | None = None,
        refuse_relative: bool | None = None,
        refuse_fragment: bool | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        if not real(grammar, str):
            raise TypeError(f"grammar must be a str, not {type(grammar).__name__}")
        # A plain str, made before it is judged: a subclass's ``__eq__`` and ``__hash__`` may say
        # what they like, and are never asked.
        named = str.__str__(grammar)
        if named not in _GRAMMARS:
            raise ValueError("grammar is neither 'iri' nor 'uri'")
        least, most = lengths(min_length, max_length, REFERENCE_DEFAULT, REFERENCE_UPPER, floor=0)
        held = schemes_option(schemes)
        relative = flag("refuse_relative", refuse_relative)
        fragment = flag("refuse_fragment", refuse_fragment)
        reading, writing = refusals(
            IriFormat,
            read_refusal,
            write_refusal,
            ("syntax", "length", "constraint"),
            ("syntax", "length", "constraint"),
        )
        set_fields(
            self,
            _grammar=named,
            _least=least,
            _most=most,
            _schemes=held,
            _relative=relative,
            _fragment=fragment,
            _read_refusal=reading,
            _write_refusal=writing,
        )

    @property
    def grammar(self) -> Grammar:
        """``'iri'`` or ``'uri'``."""
        return self._grammar

    @property
    def min_length(self) -> int:
        """The fewest code points of the text, 0 where none is set."""
        return self._least

    @property
    def max_length(self) -> int:
        """The most code points of the text, 8,192 where none is set, 65,536 at the most."""
        return self._most

    @property
    def schemes(self) -> tuple[str, ...] | None:
        """The schemes admitted in lower case, sorted and without repeats, or None."""
        return self._schemes

    @property
    def refuse_relative(self) -> bool:
        """Whether a reference with no scheme is refused."""
        return self._relative

    @property
    def refuse_fragment(self) -> bool:
        """Whether a reference with a fragment is refused."""
        return self._fragment

    def _lengths(self) -> tuple[int, int] | None:
        return self._least, self._most

    def _scan(self, piece: str) -> Found:
        parts = scan_reference(
            piece,
            iri=self._grammar == "iri",
            refuse_relative=self._relative,
            refuse_fragment=self._fragment,
        )
        if isinstance(parts, Fail):
            return parts
        scheme = parts.scheme
        if self._schemes is not None and (scheme is None or fold(scheme) not in self._schemes):
            return ConstraintFault("SCHEMES", (None if scheme is None else len(scheme),))
        return piece, parts

    # The reads.

    def read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> Iri:
        """
        The reference that the text, or the range of it, is, held to the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default an
                ``IriSyntaxError`` or an ``IriConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return Iri._make(*self._read(text, pos, endpos))

    def try_read(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> Iri | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else Iri._make(*found)

    def read_value[T](
        self,
        text: str | Octets,
        value: IriValue[T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T:
        """
        What ``value`` makes of the reference, handed by position its ``scheme``, ``userinfo``,
        ``host``, ``host_kind``, ``port``, ``path``, ``query`` and ``fragment``, as ``Iri`` names
        them. It is called once and only for a text read and admitted.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        return _parts_value(self._read(text, pos, endpos)[1], value)

    def try_read_value[T](
        self,
        text: str | Octets,
        value: IriValue[T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else _parts_value(found[1], value)

    def read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str | Octets, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(reference: object) -> str:
        if not real(reference, Iri):
            raise TypeError(f"an Iri is wanted, not a {type(reference).__name__}")
        return str(reference)

    def write(self, reference: Iri, /) -> str:
        """
        The reference's text, which this format reads back to an equal reference, where its
        grammar and its options admit it: a reference read under another grammar or wider options
        may be refused.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text: its ``syntax``, its ``length`` or its ``constraint``.
            TypeError: if ``reference`` is no ``Iri``.
        """
        return self._written(self._text_of(reference))

    def is_writable(self, reference: Iri, /) -> bool:
        """Whether ``write`` writes the reference. A wrong type raises."""
        return self._is_written(self._text_of(reference))

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _key(self) -> tuple[object, ...]:
        return (
            self._grammar,
            self._least,
            self._most,
            self._schemes,
            self._relative,
            self._fragment,
            self._read_refusal,
            self._write_refusal,
        )

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._grammar != "iri":
            given["grammar"] = self._grammar
        if self._least != 0:
            given["min_length"] = self._least
        if self._most != REFERENCE_DEFAULT:
            given["max_length"] = self._most
        if self._schemes is not None:
            given["schemes"] = self._schemes
        if self._relative:
            given["refuse_relative"] = True
        if self._fragment:
            given["refuse_fragment"] = True
        return given | self._refusals_given()


@final
class UriTemplateFormat(Format):
    """
    Reads a URI Template, RFC 6570's ``URI-Template``, and writes one, under one set of options:
    literals and expressions, each of an operator of the template's level and a list of
    variables. A template is written as read.

    ``min_length`` and ``max_length`` count the code points of the text, and are judged before
    any character is read. ``max_length`` is 8,192 where it is not set, 65,536 at the most, and 0
    is a limit: the empty text is a template. ``max_level`` admits a template of that level or
    below, 4 where it is not set. A template reads no octets.

    A read takes a ``str`` and ``pos`` and ``endpos``, as ``re.Pattern.match`` takes them.
    ``read`` answers a ``UriTemplate``, ``read_value`` what the caller's value function makes of
    its level and its variables, and ``read_str`` the text as given. The format is immutable, and
    two formats are equal where their options, once resolved, and their refusals are.

    Args:
        min_length: The fewest code points of the text, or None.
        max_length: The most code points of the text, or None.
        max_level: The highest level admitted, 1 to 4, or None.
        read_refusal: What a refused read raises: ``DEFAULT_READ_REFUSAL`` where it is None.
        write_refusal: What a refused write raises: ``DEFAULT_WRITE_REFUSAL`` where it is None.

    Raises:
        TypeError: if an option is no ``int``, or a refusal lacks a method it must have.
        ValueError: if ``min_length`` is below 0, ``max_length`` is below 0 or above 65,536,
            ``min_length`` is above ``max_length``, set or by default, or ``max_level`` is
            outside 1 to 4.
    """

    class ReadRefusal(Protocol):
        """
        What a refused read raises: each method answers the exception, and the format raises it,
        called by position and only where a read refuses. Each is handed the very text the read
        was given, the range read, and the format, then why. An index is into the text.
        """

        def syntax(
            self,
            text: str,
            pos: int,
            endpos: int,
            fmt: "UriTemplateFormat",
            reason: UriTemplateReason,
            index: int,
            /,
        ) -> Exception:
            """The range is no template."""
            ...

        def length(
            self,
            text: str,
            pos: int,
            endpos: int,
            fmt: "UriTemplateFormat",
            constraint: Constraint,
            count: int,
            bound: int,
            /,
        ) -> Exception:
            """The range is of ``count`` code points, past ``bound``, the ``'MIN_LENGTH'`` or the
            ``'MAX_LENGTH'`` of the format."""
            ...

        def bound(
            self,
            text: str,
            pos: int,
            endpos: int,
            fmt: "UriTemplateFormat",
            constraint: Constraint,
            level: int,
            bound: int,
            /,
        ) -> Exception:
            """The template is of ``level``, above ``bound``, the ``'MAX_LEVEL'`` of the format."""
            ...

    class WriteRefusal(Protocol):
        """
        What a refused write raises: each method answers the exception, called by position and
        only where a write refuses. It is handed text, never the value; a length is handed no
        text.
        """

        def syntax(
            self, text: str, fmt: "UriTemplateFormat", reason: UriTemplateReason, index: int, /
        ) -> Exception:
            """The text to write is no template."""
            ...

        def length(
            self, fmt: "UriTemplateFormat", constraint: Constraint, count: int, bound: int, /
        ) -> Exception:
            """The text to write is of ``count`` code points, past ``bound``."""
            ...

        def bound(
            self,
            text: str,
            fmt: "UriTemplateFormat",
            constraint: Constraint,
            level: int,
            bound: int,
            /,
        ) -> Exception:
            """The template is of a level above the format's."""
            ...

    STANDARD: ClassVar["UriTemplateFormat"]
    """The format of no option, and the library's refusals."""
    DEFAULT_READ_REFUSAL: ClassVar[ReadRefusal]
    """The library's refusal of a read: a ``UriTemplateSyntaxError`` or a
    ``UriTemplateConstraintError``, holding nothing of the text."""
    DEFAULT_WRITE_REFUSAL: ClassVar[WriteRefusal]
    """The library's refusal of a write: what its read's raises for the same text."""

    __slots__ = ("_least", "_level", "_most", "_read_refusal", "_write_refusal")
    # A template is a text to expand, read as written, and never a protocol element of octets.
    _reads_octets: ClassVar[bool] = False

    _least: int
    _most: int
    _level: int

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(
        self,
        *,
        min_length: int | None = None,
        max_length: int | None = None,
        max_level: int | None = None,
        read_refusal: ReadRefusal | None = None,
        write_refusal: WriteRefusal | None = None,
    ) -> None:
        least, most = lengths(min_length, max_length, TEMPLATE_DEFAULT, TEMPLATE_UPPER, floor=0)
        level = whole("max_level", max_level)
        if level is not None and level not in _LEVELS:
            raise ValueError("max_level is outside 1 to 4")
        reading, writing = refusals(
            UriTemplateFormat,
            read_refusal,
            write_refusal,
            ("syntax", "length", "bound"),
            ("syntax", "length", "bound"),
        )
        set_fields(
            self,
            _least=least,
            _most=most,
            _level=4 if level is None else level,
            _read_refusal=reading,
            _write_refusal=writing,
        )

    @property
    def min_length(self) -> int:
        """The fewest code points of the text, 0 where none is set."""
        return self._least

    @property
    def max_length(self) -> int:
        """The most code points of the text, 8,192 where none is set."""
        return self._most

    @property
    def max_level(self) -> int:
        """The highest level admitted, 4 where none is set."""
        return self._level

    def _lengths(self) -> tuple[int, int] | None:
        return self._least, self._most

    def _scan(self, piece: str) -> Found:
        found = scan_template(piece)
        if isinstance(found, Template) and found.level > self._level:
            return BoundFault("MAX_LEVEL", found.level, self._level)
        return found if isinstance(found, Fail) else (piece, found)

    # The reads.

    def read(self, text: str, /, pos: int = 0, endpos: int = END) -> UriTemplate:
        """
        The template that the text, or the range of it, is, held to the options.

        Raises:
            Exception: what the format's ``read_refusal`` answers, by default a
                ``UriTemplateSyntaxError`` or a ``UriTemplateConstraintError``.
            TypeError: if the text is no ``str`` or a position no ``int``.
        """
        return UriTemplate._make(*self._read(text, pos, endpos))

    def try_read(self, text: str, /, pos: int = 0, endpos: int = END) -> UriTemplate | None:
        """As ``read``, with None in place of a refusal. A wrong type still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else UriTemplate._make(*found)

    def read_value[T](
        self,
        text: str,
        value: Callable[[int, tuple[str, ...]], T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T:
        """
        What ``value`` makes of the template, handed by position its level, 1 to 4, and the names
        of its variables in the order of their first use, each once. It is called once and only
        for a text read and admitted.

        Raises:
            Exception: what the format's ``read_refusal`` answers.
            TypeError: if ``value`` answers None, the text is no ``str`` or a position no ``int``.
        """
        found: Template = self._read(text, pos, endpos)[1]
        return made(value(found.level, found.variables))

    def try_read_value[T](
        self,
        text: str,
        value: Callable[[int, tuple[str, ...]], T],
        /,
        pos: int = 0,
        endpos: int = END,
    ) -> T | None:
        """As ``read_value``, with None in place of a refusal. An answer of None still raises."""
        found = self._try(text, pos, endpos)
        return None if found is None else made(value(found[1].level, found[1].variables))

    def read_str(self, text: str, /, pos: int = 0, endpos: int = END) -> str:
        """The text, or the range of it, as given, a plain ``str``, where ``read`` reads it."""
        return self._read_str(text, pos, endpos)

    def try_read_str(self, text: str, /, pos: int = 0, endpos: int = END) -> str | None:
        """As ``read_str``, with None in place of a refusal."""
        return self._try_read_str(text, pos, endpos)

    def is_valid(self, text: str, /, pos: int = 0, endpos: int = END) -> bool:
        """Whether a read of the text, or the range of it, would answer, and not refuse it."""
        return self._is_valid(text, pos, endpos)

    # The writes.

    @staticmethod
    def _text_of(template: object) -> str:
        if not real(template, UriTemplate):
            raise TypeError(f"a UriTemplate is wanted, not a {type(template).__name__}")
        return str(template)

    def write(self, template: UriTemplate, /) -> str:
        """
        The template's text, which this format reads back to an equal template, where its options
        admit it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text: its ``length`` or its ``bound``.
            TypeError: if ``template`` is no ``UriTemplate``.
        """
        return self._written(self._text_of(template))

    def is_writable(self, template: UriTemplate, /) -> bool:
        """Whether ``write`` writes the template. A wrong type raises."""
        return self._is_written(self._text_of(template))

    def write_str(self, text: str, /) -> str:
        """
        The text as given, a plain ``str``, where ``read_str`` reads it.

        Raises:
            Exception: what the format's ``write_refusal`` answers where the read refuses the
                text.
            TypeError: if the text is no ``str``.
        """
        return self._write_str(text)

    def is_writable_str(self, text: str, /) -> bool:
        """Whether ``write_str`` writes the text: what ``is_valid`` answers of it."""
        return self._is_writable_str(text)

    def _key(self) -> tuple[object, ...]:
        return (self._least, self._most, self._level, self._read_refusal, self._write_refusal)

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._least != 0:
            given["min_length"] = self._least
        if self._most != TEMPLATE_DEFAULT:
            given["max_length"] = self._most
        if self._level != 4:
            given["max_level"] = self._level
        return given | self._refusals_given()


library(MailboxFormat, MailboxSyntaxError, MailboxConstraintError)
library(IriFormat, IriSyntaxError, IriConstraintError)
library(UriTemplateFormat, UriTemplateSyntaxError, UriTemplateConstraintError)
MailboxFormat.STANDARD = MailboxFormat()
IriFormat.STANDARD = IriFormat()
UriTemplateFormat.STANDARD = UriTemplateFormat()
