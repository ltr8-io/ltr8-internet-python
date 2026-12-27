"""A mailbox: RFC 5322's ``addr-spec``, as an SMTP mailbox."""

from typing import Any, final

from ._errors import Fail
from ._frozen import Frozen, no_subclass
from ._scan_mailbox import Address, scan_mailbox

DEFAULT_MAX_LENGTH = 1024
UPPER_BOUND = 8192


@final
class Mailbox(Frozen):
    """
    A mailbox read: the text before the first ``@`` and the text after it. It is immutable and
    hashable, and equal by its text. It is made by the reads of ``MailboxFormat``, and by nothing
    else.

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
        raise TypeError("a Mailbox is made by a read of a format, and by nothing else")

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

    def __str__(self) -> str:
        return f"{self._local}@{self._domain}"

    def __repr__(self) -> str:
        # The read that makes it, as 1.0.0's ``Mailbox.parse(…)`` was: it evaluates to an equal
        # mailbox where the format of no option reads it, as 1.0.0's did.
        return f"MailboxFormat.STANDARD.read({str(self)!a})"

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
