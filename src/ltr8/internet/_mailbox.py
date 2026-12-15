"""A mailbox: RFC 5322's ``addr-spec``, as an SMTP mailbox, and the parser that holds it."""

from typing import Any, final

from ._errors import (
    Constraint,
    Fail,
    MailboxConstraintError,
    MailboxSyntaxError,
)
from ._frozen import Frozen, Parser, flag, lengths, no_subclass, whole
from ._scan_mailbox import Address, scan_mailbox
from ._text import WHOLE, read, read_limited

DEFAULT_MAX_LENGTH = 1024
UPPER_BOUND = 8192


@final
class Mailbox(Frozen):
    """
    A mailbox read: the text before the first ``@`` and the text after it. It is immutable and
    hashable, and equal by its text. It is made by ``Mailbox.parse`` and the parsers.

    Attributes:
        local_part: The local part as written.
        domain: The domain as written.
    """

    __slots__ = ("_domain", "_local")

    _local: str
    _domain: str

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("a Mailbox is made by Mailbox.parse, and by nothing else")

    @classmethod
    def _make(cls, address: Address) -> "Mailbox":
        made = object.__new__(cls)
        object.__setattr__(made, "_local", address.local_part)
        object.__setattr__(made, "_domain", address.domain)
        return made

    @property
    def local_part(self) -> str:
        """The local part as written."""
        return self._local

    @property
    def domain(self) -> str:
        """The domain as written."""
        return self._domain

    @classmethod
    def parse(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> "Mailbox":
        """
        Reads an SMTP mailbox: a local part of at most 64 octets of UTF-8, ``@``, and a host name.

        Raises:
            MailboxSyntaxError: if the text is no mailbox.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        return _DEFAULT.parse(text, pos, endpos)

    @classmethod
    def try_parse(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> "Mailbox | None":
        """As ``parse``, with None in place of a refusal."""
        return _DEFAULT.try_parse(text, pos, endpos)

    @classmethod
    def is_valid(cls, text: str, /, pos: int = 0, endpos: int = WHOLE) -> bool:
        """Whether ``parse`` reads the text, or the part of it."""
        return _DEFAULT.is_valid(text, pos, endpos)

    def __str__(self) -> str:
        return f"{self._local}@{self._domain}"

    def __repr__(self) -> str:
        return f"Mailbox.parse({str(self)!a})"

    def __eq__(self, other: object) -> bool:
        if type(other) is not Mailbox:
            return NotImplemented
        return (self._local, self._domain) == (other._local, other._domain)

    def __hash__(self) -> int:
        return hash((Mailbox, self._local, self._domain))

    def __reduce__(self) -> tuple[Any, ...]:
        return _remake, (self._local, self._domain)


def _remake(local: str, domain: str) -> Mailbox:
    found = scan_mailbox(f"{local}@{domain}", dot_atom_domain=True, internationalized=True)
    if isinstance(found, Fail):
        raise ValueError("the pickle holds no mailbox")
    return Mailbox._make(Address(local, domain))


@final
class MailboxParser(Parser[Mailbox]):
    """
    Reads a mailbox as ``Mailbox.parse`` does, with options. It is immutable, so it may be shared
    between threads.

    ``allow_dot_atom_domain`` reads the domain as any ``dot-atom-text``, and the whole text as one,
    of 1,024 code points at most by default and 8,192 at the most. ``allow_internationalized``
    admits a character beyond ASCII (RFC 6531). ``min_length`` and ``max_length`` are of the code
    points of the text, and are options of ``allow_dot_atom_domain`` alone.

    Raises:
        TypeError: if an option is of the wrong type.
        ValueError: if a length is set without ``allow_dot_atom_domain``, is below 0, ``max_length``
            is above 8,192, or ``min_length`` is above ``max_length``.
    """

    __slots__ = ("_dot", "_international", "_least", "_most")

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
    ) -> None:
        dot = flag("allow_dot_atom_domain", allow_dot_atom_domain, False)
        international = flag("allow_internationalized", allow_internationalized, False)
        given = (whole("min_length", min_length), whole("max_length", max_length))
        if not dot and given != (None, None):
            raise ValueError("min_length and max_length are options of allow_dot_atom_domain")
        least, most = lengths(min_length, max_length, DEFAULT_MAX_LENGTH, UPPER_BOUND, floor=1)
        object.__setattr__(self, "_dot", dot)
        object.__setattr__(self, "_international", international)
        object.__setattr__(self, "_least", least)
        object.__setattr__(self, "_most", most)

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

    def parse(self, text: str, /, pos: int = 0, endpos: int = WHOLE) -> Mailbox:
        """
        As ``Mailbox.parse`` reads, held to the options.

        Raises:
            MailboxSyntaxError: if the text is no mailbox.
            MailboxConstraintError: if its length is one that an option refuses.
            TypeError: if the text is not a ``str`` or a position is no ``int``.
        """
        if self._dot:
            return read_limited(
                text,
                pos,
                endpos,
                (self._least, self._most),
                self._scan,
                MailboxSyntaxError,
                MailboxConstraintError,
            )
        return read(text, pos, endpos, self._scan, MailboxSyntaxError)

    def _scan(self, s: str) -> Mailbox | Fail:
        found = scan_mailbox(s, dot_atom_domain=self._dot, internationalized=self._international)
        return found if isinstance(found, Fail) else Mailbox._make(found)

    def violation(self, mailbox: Mailbox, /) -> Constraint | None:
        """
        The option that the mailbox breaks: none, since a length is of a text.

        Raises:
            TypeError: if the argument is no ``Mailbox``.
        """
        if not isinstance(mailbox, Mailbox):
            raise TypeError(f"a Mailbox is wanted, not a {type(mailbox).__name__}")
        return None

    def _key(self) -> tuple[Any, ...]:
        return (self._dot, self._international, self._least, self._most)

    def _given(self) -> dict[str, Any]:
        given: dict[str, Any] = {}
        if self._dot:
            given["allow_dot_atom_domain"] = True
            if self._least != 0:
                given["min_length"] = self._least
            if self._most != DEFAULT_MAX_LENGTH:
                given["max_length"] = self._most
        if self._international:
            given["allow_internationalized"] = True
        return given


_DEFAULT = MailboxParser()
