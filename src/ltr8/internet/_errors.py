"""The refusals of a text, of a value and of an expansion, and the types of what they carry."""

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Literal, TypeAlias

# A minor version may add a reason; a caller that matches every reason keeps a default arm.
AddressReason: TypeAlias = Literal[
    "UNEXPECTED_CHARACTER",
    "UNEXPECTED_END",
    "LEADING_ZERO",
    "OCTET_ABOVE_255",
    "OCTET_COUNT",
    "GROUP_TOO_LONG",
    "GROUP_COUNT",
    "SECOND_COMPRESSION",
]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
NetworkReason: TypeAlias = Literal["SLASH", "PREFIX_LENGTH", "PREFIX_ABOVE_WIDTH", "ADDRESS"]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
EuiReason: TypeAlias = Literal["DIGIT", "SEPARATOR", "LENGTH"]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
HostReason: TypeAlias = Literal[
    "EMPTY",
    "PERCENT_ENCODED",
    "TRAILING_DOT",
    "EMPTY_LABEL",
    "INTERNATIONALIZED_LABEL",
    "NOT_AN_A_LABEL",
    "LABEL_CHARACTER",
    "LABEL_HYPHEN",
    "RESERVED_HYPHENS",
    "NOT_NFC",
    "LEADING_COMBINING_MARK",
    "CHARACTER_NOT_PERMITTED",
    "LABEL_TOO_LONG",
    "LAST_LABEL_DIGIT",
    "BIDI_RULE",
    "NAME_TOO_LONG",
    "ZONE_IDENTIFIER",
    "NOT_IPV6",
    "NOT_IPV4",
]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
PunycodeReason: TypeAlias = Literal["NOT_BASIC", "DIGIT", "TRUNCATED", "OVERFLOW", "CODE_POINT"]
# A minor version may add a limit; a caller that matches every limit keeps a default arm.
PunycodeLimit: TypeAlias = Literal["TOO_LONG"]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
IriReason: TypeAlias = Literal[
    "NON_ASCII",
    "CHARACTER",
    "PERCENT_ENCODING",
    "PRIVATE_USE",
    "NOT_UCSCHAR",
    "UNCLOSED_IP_LITERAL",
    "AFTER_IP_LITERAL",
    "IPV6_ADDRESS",
    "IP_FUTURE",
    "PORT",
    "COLON_IN_FIRST_SEGMENT",
    "MISSING_SCHEME",
    "FRAGMENT",
]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
MailboxReason: TypeAlias = Literal[
    "MISSING_AT",
    "SECOND_AT",
    "EMPTY_LOCAL_PART",
    "EMPTY_DOMAIN",
    "EMPTY_ATOM",
    "CHARACTER",
    "LOCAL_PART_TOO_LONG",
    "DOMAIN",
    "DOMAIN_TOO_LONG",
]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
UriTemplateReason: TypeAlias = Literal[
    "LITERAL",
    "NOT_UCSCHAR",
    "PERCENT_ENCODING",
    "UNCLOSED_EXPRESSION",
    "RESERVED_OPERATOR",
    "VARIABLE_NAME",
    "MODIFIER",
]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
ExpansionReason: TypeAlias = Literal["PREFIX_OF_COMPOSITE", "NOT_UNICODE"]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
HostPortReason: TypeAlias = Literal[
    "UNCLOSED_IP_LITERAL",
    "AFTER_IP_LITERAL",
    "UNBRACKETED_IPV6",
    "HOST",
    "HOST_TOO_LONG",
    "MISSING_PORT",
    "PORT",
    "PORT_RANGE",
]
# A minor version may add a reason; a caller that matches every reason keeps a default arm.
InternetTextReason: TypeAlias = Literal[
    "SCOPED_ADDRESS", "EUI_WIDTH", "PREFIX_LENGTH", "CODE_POINT"
]
# A minor version may add a constraint; a caller that matches every constraint keeps a default arm.
Constraint: TypeAlias = Literal[
    "ZERO_HOST_BITS",
    "MIN_PREFIX",
    "MAX_PREFIX",
    "WITHIN",
    "EXCLUDING",
    "MIN_LENGTH",
    "MAX_LENGTH",
    "SCHEMES",
    "MAX_LEVEL",
    "MIN_PORT",
    "MAX_PORT",
]


@dataclass(frozen=True, slots=True)
class Fail:
    """A refusal found by a scan, before it is an exception: the reason, and where, if anywhere."""

    reason: str
    index: int | None
    # A host and port's refusal of its host: the reason of the host's own.
    cause: str | None = None


class InternetError(ValueError):
    """
    Raised by every read of a format that refuses, by default, and by every write that refuses a
    text or a value its read would refuse. A refusal of a text is an ``InternetSyntaxError`` and
    one by an option an ``InternetConstraintError``. Each base keeps the name it had in
    1.0, when a parser raised it.
    """


class AddressParserError(InternetError):
    """
    Raised by every read of an address that refuses: an ``AddressSyntaxError`` or an
    ``AddressConstraintError``, and no other. A later version may add a kind, so a caller keeps a
    default arm.
    """


class NetworkParserError(InternetError):
    """
    Raised by every read of a network that refuses: a ``NetworkSyntaxError`` or a
    ``NetworkConstraintError``, and no other. A later version may add a kind, so a caller keeps a
    default arm.
    """


class HostParserError(InternetError):
    """
    Raised by every read of a host name or a host that refuses: a ``HostSyntaxError``, and no
    other. A later version may add a kind, so a caller keeps a default arm.
    """


class PunycodeError(InternetError):
    """
    Raised by every read or write of Punycode that refuses: a ``PunycodeSyntaxError`` or a
    ``PunycodeLimitError``, and no other. A later version may add a kind, so a caller keeps a
    default arm.
    """


class IriParserError(InternetError):
    """
    Raised by every read of a URI or an IRI reference that refuses: an ``IriSyntaxError`` or an
    ``IriConstraintError``, and no other. A later version may add a kind, so a caller keeps a
    default arm.
    """


class MailboxParserError(InternetError):
    """
    Raised by every read of a mailbox that refuses: a ``MailboxSyntaxError`` or a
    ``MailboxConstraintError``, and no other. A later version may add a kind, so a caller keeps a
    default arm.
    """


class UriTemplateParserError(InternetError):
    """
    Raised by every read of a URI Template that refuses: a ``UriTemplateSyntaxError`` or a
    ``UriTemplateConstraintError``, and no other. A refusal of an expansion is none of them, and a
    later version may add a kind, so a caller keeps a default arm.
    """


class HostPortParserError(InternetError):
    """
    Raised by every read of a host and port that refuses: a ``HostPortSyntaxError`` or a
    ``HostPortConstraintError``, and no other. A later version may add a kind, so a caller keeps a
    default arm.
    """


class InternetSyntaxError[R: str](InternetError):
    """
    Raised when a text is no value of the format asked: the base of the syntax errors, whose
    ``reason`` is one of the format's.

    ``str(error)``, the message, is for reading and may be logged whatever the text: it holds
    numbers and no character of the text. No attribute holds the text, and neither does the error
    that caused it. The traceback of an error that was caught does, as any exception's does:
    ``error.with_traceback(None)`` lets go of it.

    Attributes:
        reason: Why the text was refused, the first fault that the contract's order meets.
        index: Where, as an index of code points into the text passed, and not into the part that
            ``pos`` and ``endpos`` gave. It is ``None`` where the reason names no position.
    """

    reason: R
    index: int | None

    def __init__(self, message: str, reason: R, index: int | None) -> None:
        # All three are the exception's args, so that it pickles and copies as any exception does.
        super().__init__(message, reason, index)
        self.reason = reason
        self.index = index

    def __str__(self) -> str:
        return str(self.args[0])


class InternetConstraintError(InternetError):
    """
    Raised when a format reads, or writes, a text that its options or its rule refuse. The refusal
    holds nothing of the text and no value: a caller who wants the value reads the text with no
    option on it and asks ``is_writable_value`` or the like of the format.

    Attributes:
        constraint: The option or the rule broken, in upper case as the option is named.
    """

    constraint: Constraint

    def __init__(self, message: str, constraint: Constraint) -> None:
        super().__init__(message, constraint)
        self.constraint = constraint

    def __str__(self) -> str:
        return str(self.args[0])


class _BoundedConstraintError(InternetConstraintError):
    """
    A constraint error that carries ``bound``, of every format that has constraints.

    Attributes:
        bound: The figure of the option that was broken, an ``int``, where that figure is a whole
            number: the caller's own or the default. ``None`` for a constraint with no such
            figure. It is the format's bound and nothing of the text: never the figure read.
    """

    bound: int | None

    def __init__(self, message: str, constraint: Constraint, bound: int | None = None) -> None:
        super().__init__(message, constraint)
        # The figure is an argument too, so that the error pickles and copies as any exception
        # does.
        self.args = (message, constraint, bound)
        self.bound = bound


class _LengthBoundedConstraintError(_BoundedConstraintError):
    """
    A constraint error of a format that holds a text to a length: it carries ``bound`` and
    ``count``.

    Attributes:
        bound: The figure of the option that was broken, an ``int``: for ``'MIN_LENGTH'`` and
            ``'MAX_LENGTH'`` the length the text was held to, in code points, and for a
            template's ``'MAX_LEVEL'`` its ``max_level``; ``None`` for a reference's
            ``'SCHEMES'``, a set. It is the bound and nothing of the text.
        count: The text's length, in code points, an ``int``, for ``'MIN_LENGTH'`` and
            ``'MAX_LENGTH'``: of the text read, or of the text a write would have written. A
            maximal subpart of octets that are no UTF-8 counts one. ``None`` for every other
            constraint. It is a count and nothing of the text.
    """

    count: int | None

    def __init__(
        self,
        message: str,
        constraint: Constraint,
        bound: int | None = None,
        count: int | None = None,
    ) -> None:
        super().__init__(message, constraint, bound)
        self.args = (message, constraint, bound, count)
        self.count = count


class AddressConstraintError(_BoundedConstraintError, AddressParserError):
    """
    Raised when an address is one that a format's ``within`` or ``excluding`` refuses. Each is a
    set, of no figure, so ``bound`` is None.
    """


class NetworkConstraintError(_BoundedConstraintError, NetworkParserError):
    """
    Raised when a network format reads a network that its rule or its options refuse. ``bound``
    is the format's ``min_prefix`` for ``'MIN_PREFIX'`` and its ``max_prefix`` for
    ``'MAX_PREFIX'``, never the prefix length read, and ``None`` for ``'ZERO_HOST_BITS'``,
    ``'WITHIN'`` and ``'EXCLUDING'``.
    """


class IriConstraintError(_LengthBoundedConstraintError, IriParserError):
    """Raised when a reference format refuses a text for its length or a reference for an option."""


class MailboxConstraintError(_LengthBoundedConstraintError, MailboxParserError):
    """Raised when a mailbox format refuses a text for its length."""


class UriTemplateConstraintError(_LengthBoundedConstraintError, UriTemplateParserError):
    """
    Raised when a template format refuses a text for its length or a template for its level.
    ``bound`` of ``'MAX_LEVEL'`` is the format's ``max_level``, never the template's level.
    """


class HostPortConstraintError(_BoundedConstraintError, HostPortParserError):
    """
    Raised when a host and port format refuses a host and port for an option. ``bound`` is the
    format's ``min_port`` for ``'MIN_PORT'`` and its ``max_port`` for ``'MAX_PORT'``, never the
    port read.
    """


class AddressSyntaxError(InternetSyntaxError[AddressReason], AddressParserError):
    """
    Raised when a text is no IPv4 or IPv6 address. ``index`` is an ``int`` for every reason:
    ``'UNEXPECTED_CHARACTER'`` and ``'UNEXPECTED_END'`` (the text's length), ``'LEADING_ZERO'``,
    ``'OCTET_ABOVE_255'``, ``'OCTET_COUNT'``, ``'GROUP_TOO_LONG'``, ``'GROUP_COUNT'`` and
    ``'SECOND_COMPRESSION'``.
    """

    index: int

    def __init__(self, message: str, reason: AddressReason, index: int) -> None:
        super().__init__(message, reason, index)


class NetworkSyntaxError(InternetSyntaxError[NetworkReason], NetworkParserError):
    """
    Raised when a text is no network. ``'ADDRESS'`` is an address that is none of the family, at
    the index of the address's own refusal. ``index`` is an ``int`` for every reason.
    """

    index: int

    def __init__(self, message: str, reason: NetworkReason, index: int) -> None:
        super().__init__(message, reason, index)


class EuiSyntaxError(InternetSyntaxError[EuiReason]):
    """Raised when a text is no EUI-48 or EUI-64. ``index`` is an ``int`` for every reason."""

    index: int

    def __init__(self, message: str, reason: EuiReason, index: int) -> None:
        super().__init__(message, reason, index)


class HostSyntaxError(InternetSyntaxError[HostReason], HostParserError):
    """
    Raised when a text is no host name or no host. ``index`` is ``None`` for ``'NAME_TOO_LONG'``,
    which names no place. A ``write`` of a value is refused as the read of the text it would have
    written, at the index that read gives.
    """


class PunycodeSyntaxError(InternetSyntaxError[PunycodeReason], PunycodeError):
    """Raised when a text is no Punycode. ``index`` is an ``int`` for every reason."""

    index: int

    def __init__(self, message: str, reason: PunycodeReason, index: int) -> None:
        super().__init__(message, reason, index)


class PunycodeLimitError(PunycodeError):
    """
    Raised when a text read as Punycode, or a text or a Punycode written, is of more than 256 code
    points, which no option moves: the text is to be read or written another way. The refusal holds
    nothing of the text, and ``str(error)`` is safe to log.

    Attributes:
        limit: ``'TOO_LONG'``.
        bound: The limit's figure, an ``int``: 256 code points.
        index: Where the text read is cut, as an index of code points into the text passed, and not
            into the part that ``pos`` and ``endpos`` gave. It is ``None`` of a text written.
    """

    limit: PunycodeLimit
    bound: int
    index: int | None

    def __init__(self, message: str, limit: PunycodeLimit, bound: int, index: int | None) -> None:
        super().__init__(message, limit, bound, index)
        self.limit = limit
        self.bound = bound
        self.index = index

    def __str__(self) -> str:
        return str(self.args[0])


class IriSyntaxError(InternetSyntaxError[IriReason], IriParserError):
    """Raised when a text is no URI or IRI reference. ``index`` is an ``int`` for every reason."""

    index: int

    def __init__(self, message: str, reason: IriReason, index: int) -> None:
        super().__init__(message, reason, index)


class MailboxSyntaxError(InternetSyntaxError[MailboxReason], MailboxParserError):
    """
    Raised when a text is no mailbox. ``index`` is ``None`` for ``'LOCAL_PART_TOO_LONG'`` and
    ``'DOMAIN_TOO_LONG'``.
    """


class UriTemplateSyntaxError(InternetSyntaxError[UriTemplateReason], UriTemplateParserError):
    """Raised when a text is no URI Template. ``index`` is an ``int`` for every reason."""

    index: int

    def __init__(self, message: str, reason: UriTemplateReason, index: int) -> None:
        super().__init__(message, reason, index)


class HostPortSyntaxError(InternetSyntaxError[HostPortReason], HostPortParserError):
    """
    Raised when a text is no host and port. ``index`` is ``None`` for ``'HOST_TOO_LONG'``, which
    names no place. A ``write`` of a value is refused as the read of the text it would have
    written, at the index that read gives.
    Where the host is what was refused, ``__cause__`` is the ``HostSyntaxError`` of the host, which
    holds nothing of the text either, at the index this one has.
    """


class InternetTextError(ValueError):
    """
    Raised by a write of a value that no text of the form spells, by default: an IPv6 address with
    a zone identifier, an EUI of another width than the format's, or a prefix length outside 0 to
    the width of the family; and by ``encode_punycode`` of a text holding a lone surrogate, whose
    Punycode every read refuses. It holds nothing of the value, and no index, and is no
    ``InternetError``: the value was never read.

    Attributes:
        reason: ``'SCOPED_ADDRESS'``, ``'EUI_WIDTH'``, ``'PREFIX_LENGTH'`` or ``'CODE_POINT'``.
    """

    reason: InternetTextReason

    def __init__(self, message: str, reason: InternetTextReason) -> None:
        super().__init__(message, reason)
        self.reason = reason

    def __str__(self) -> str:
        return str(self.args[0])


class UriTemplateExpansionError(InternetError):
    """
    Raised when a template is expanded with a value that it cannot be expanded with. The refusal
    holds nothing of the template or of the variables.

    Attributes:
        reason: ``'PREFIX_OF_COMPOSITE'``, a prefix modifier on a variable that is a list or a map
            with a member, or ``'NOT_UNICODE'``, a lone surrogate in what is expanded.
        index: Where the variable's name stands in the template, in code points.
    """

    reason: ExpansionReason
    index: int

    def __init__(self, message: str, reason: ExpansionReason, index: int) -> None:
        super().__init__(message, reason, index)
        self.reason = reason
        self.index = index

    def __str__(self) -> str:
        return str(self.args[0])


def _table(table: dict[str, str]) -> Mapping[str, str]:
    """A table of messages that no caller can change."""
    return MappingProxyType(table)


_ADDRESS: Mapping[str, str] = _table(
    {
        "UNEXPECTED_CHARACTER": "the character at index {0} cannot stand there",
        "UNEXPECTED_END": "the text ends at index {0}, and the address goes on",
        "LEADING_ZERO": "the decimal octet that begins before index {0} has a leading zero",
        "OCTET_ABOVE_255": "the decimal octet is above 255, at index {0}",
        "OCTET_COUNT": "the point at index {0} follows the fourth decimal octet",
        "GROUP_TOO_LONG": "the group has a fifth hexadecimal digit at index {0}",
        "GROUP_COUNT": "the part at index {0} has no room left in the address",
        "SECOND_COMPRESSION": "the compression at index {0} is the second",
    }
)
_NETWORK: Mapping[str, str] = _table(
    {
        "SLASH": "the network has no slash, or more than one, as index {0} shows",
        "PREFIX_LENGTH": "the prefix length is empty, has a leading zero or is no "
        "number, at index {0}",
        "PREFIX_ABOVE_WIDTH": "the prefix length that begins at index {0} is above the "
        "address's width",
        "ADDRESS": "the address of the network is refused at index {0}",
    }
)
_EUI: Mapping[str, str] = _table(
    {
        "DIGIT": "the character at index {0} is no hexadecimal digit",
        "SEPARATOR": "the character at index {0} is not the separator that the form has there",
        "LENGTH": "the text is shorter or longer than the form, as index {0} shows",
    }
)
_HOST: Mapping[str, str] = _table(
    {
        "EMPTY": "the text is empty",
        "PERCENT_ENCODED": "the percent sign at index {0} begins an encoding, which no name holds",
        "TRAILING_DOT": "the dot at index {0} ends the name",
        "EMPTY_LABEL": "the label at index {0} is empty",
        "INTERNATIONALIZED_LABEL": "the label at index {0} is internationalized, which the "
        "format refuses",
        "NOT_AN_A_LABEL": "the label at index {0} begins xn-- and is no A-label",
        "LABEL_CHARACTER": "the character at index {0} is no letter, digit or hyphen",
        "LABEL_HYPHEN": "the hyphen at index {0} begins or ends a label",
        "RESERVED_HYPHENS": "the hyphens at index {0} are in the third and fourth places "
        "of a label",
        "NOT_NFC": "the label at index {0} is not in normalization form C",
        "LEADING_COMBINING_MARK": "the label at index {0} begins with a combining mark",
        "CHARACTER_NOT_PERMITTED": "the character at index {0} is not permitted in a label",
        "LABEL_TOO_LONG": "the label at index {0} is longer than 63 octets as an A-label",
        "LAST_LABEL_DIGIT": "the last label, which begins at index {0}, begins with a "
        "decimal digit",
        "BIDI_RULE": "the label at index {0} breaks the Bidi rule of a name that reads "
        "right to left",
        "NAME_TOO_LONG": "the name is longer than 253 octets as A-labels",
        "ZONE_IDENTIFIER": "the percent sign at index {0} begins a zone identifier",
        "NOT_IPV6": "the text is no IPv6 address, as index {0} shows",
        "NOT_IPV4": "the text is no IPv4 address, as index {0} shows",
    }
)
_PUNYCODE: Mapping[str, str] = _table(
    {
        "NOT_BASIC": "the character at index {0} is beyond ASCII before the last hyphen",
        "DIGIT": "the character at index {0} is no digit of base 36",
        "TRUNCATED": "the text ends at index {0}, inside an integer",
        "OVERFLOW": "the integer that begins at index {0} is past 2^31 - 1",
        "CODE_POINT": "the integer that begins at index {0} gives no code point",
    }
)
_IRI: Mapping[str, str] = _table(
    {
        "NON_ASCII": "the character at index {0} is beyond ASCII, and the reference is a URI",
        "CHARACTER": "the character at index {0} cannot stand in its component",
        "PERCENT_ENCODING": "the percent sign at index {0} is not followed by two "
        "hexadecimal digits",
        "PRIVATE_USE": "the private use character at index {0} stands outside the query",
        "NOT_UCSCHAR": "the character at index {0} is no ucschar and no iprivate",
        "UNCLOSED_IP_LITERAL": "the bracket at index {0} is never closed",
        "AFTER_IP_LITERAL": "the character at index {0} follows the closing bracket",
        "IPV6_ADDRESS": "the literal at index {0} is no IPv6 address",
        "IP_FUTURE": "the literal at index {0} is no IPvFuture",
        "PORT": "the character at index {0} is no digit of the port",
        "COLON_IN_FIRST_SEGMENT": "the colon at index {0} is in the first segment of a "
        "relative path",
        "MISSING_SCHEME": "the reference has no scheme, which the format refuses",
        "FRAGMENT": "the number sign at index {0} begins a fragment, which the format refuses",
    }
)
_MAILBOX: Mapping[str, str] = _table(
    {
        "MISSING_AT": "the text has no at sign, and ends at index {0}",
        "SECOND_AT": "the at sign at index {0} is the second",
        "EMPTY_LOCAL_PART": "the local part is empty",
        "EMPTY_DOMAIN": "the domain is empty, and the text ends at index {0}",
        "EMPTY_ATOM": "an atom is empty at index {0}",
        "CHARACTER": "the character at index {0} cannot stand there",
        "LOCAL_PART_TOO_LONG": "the local part is longer than 64 octets",
        "DOMAIN": "the domain is no host name, as index {0} shows",
        "DOMAIN_TOO_LONG": "the domain is longer than 253 octets as A-labels",
    }
)
_TEMPLATE: Mapping[str, str] = _table(
    {
        "LITERAL": "the character at index {0} cannot stand outside an expression",
        "NOT_UCSCHAR": "the character at index {0} is no ucschar and no iprivate",
        "PERCENT_ENCODING": "the percent sign at index {0} is not followed by two "
        "hexadecimal digits",
        "UNCLOSED_EXPRESSION": "the brace at index {0} is never closed",
        "RESERVED_OPERATOR": "the character at index {0} is an operator that is reserved",
        "VARIABLE_NAME": "the name that the character at index {0} belongs to is not a name",
        "MODIFIER": "the modifier that the character at index {0} belongs to is not one",
    }
)
_EXPANSION: Mapping[str, str] = _table(
    {
        "PREFIX_OF_COMPOSITE": "the variable at index {0} of the template is a list or a map "
        "with a prefix",
        "NOT_UNICODE": "the variable at index {0} of the template holds a lone surrogate",
    }
)
_HOST_PORT: Mapping[str, str] = _table(
    {
        "UNCLOSED_IP_LITERAL": "the bracket at index {0} is never closed",
        "AFTER_IP_LITERAL": "the character at index {0} follows the closing bracket",
        "UNBRACKETED_IPV6": "the colon at index {0} is the second, and the address has no brackets",
        "HOST": "the host is refused, as index {0} shows",
        "HOST_TOO_LONG": "the host is longer than 253 octets as A-labels",
        "MISSING_PORT": "the text ends at index {0} with no port, which the format refuses",
        "PORT": "the character at index {0} is no digit of the port",
        "PORT_RANGE": "the port that begins at index {0} is above 65535",
    }
)

_CONSTRAINTS: Mapping[str, str] = _table(
    {
        "ZERO_HOST_BITS": "the network has a bit set past its prefix",
        "MIN_PREFIX": "the prefix length is below min_prefix",
        "MAX_PREFIX": "the prefix length is above max_prefix",
        "WITHIN": "the value is inside none of the networks of within",
        "EXCLUDING": "the value is inside a network of excluding",
        "MIN_LENGTH": "the text is shorter than min_length, {0} code points",
        "MAX_LENGTH": "the text is longer than max_length, {0} code points",
        "SCHEMES": "the scheme is none of the schemes",
        "MAX_LEVEL": "the template is of a level above max_level",
        "MIN_PORT": "the port is below min_port",
        "MAX_PORT": "the port is above max_port",
    }
)

_MESSAGES: Mapping[type, Mapping[str, str]] = MappingProxyType(
    {
        AddressSyntaxError: _ADDRESS,
        NetworkSyntaxError: _NETWORK,
        EuiSyntaxError: _EUI,
        HostSyntaxError: _HOST,
        PunycodeSyntaxError: _PUNYCODE,
        IriSyntaxError: _IRI,
        MailboxSyntaxError: _MAILBOX,
        UriTemplateSyntaxError: _TEMPLATE,
        HostPortSyntaxError: _HOST_PORT,
    }
)


def message_of(kind: type, reason: str, index: int | None) -> str:
    """The message of a refusal: its reason's sentence, with the index and nothing of the text."""
    return _MESSAGES[kind][reason].format(index)


def constraint_of[E: InternetConstraintError](
    kind: type[E], name: Constraint, limit: int | None = None, count: int | None = None
) -> E:
    """
    The refusal of a text or a value by an option or a rule, raised where it is made. ``limit``
    is the figure of the option that was broken, the caller's own or the default, and None where
    the constraint has none. A length's message states it. A format that holds a figure to a
    bound carries it as ``bound``, and a format that holds a length the text's length as
    ``count``.
    """
    message = _CONSTRAINTS[name].format(limit)
    if issubclass(kind, _LengthBoundedConstraintError):
        return kind(message, name, limit, count)
    if issubclass(kind, _BoundedConstraintError):
        return kind(message, name, limit)
    return kind(message, name)


PUNYCODE_LONGEST = 256


def punycode_limit(index: int | None) -> PunycodeLimitError:
    """The refusal of a Punycode past 256 code points, read or written, raised where it is made."""
    return PunycodeLimitError(_PUNYCODE_LIMIT, "TOO_LONG", PUNYCODE_LONGEST, index)


_PUNYCODE_LIMIT = "the Punycode is longer than 256 code points"


def expansion_of(reason: ExpansionReason, index: int) -> UriTemplateExpansionError:
    """The refusal of an expansion, raised where it is made."""
    return UriTemplateExpansionError(_EXPANSION[reason].format(index), reason, index)


_TEXT: Mapping[str, str] = _table(
    {
        "SCOPED_ADDRESS": "the value is an IPv6 address with a zone identifier, which no text of "
        "the form holds",
        "EUI_WIDTH": "the value is an EUI of another width than the format's",
        "PREFIX_LENGTH": "the prefix length is outside 0 to the width of the family's address",
        "CODE_POINT": "the text holds a lone surrogate",
    }
)


def unwritable_of(reason: InternetTextReason) -> InternetTextError:
    """The refusal of a value that no text of the form spells, raised where it is made."""
    return InternetTextError(_TEXT[reason], reason)
