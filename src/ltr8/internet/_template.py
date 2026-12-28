"""
A URI Template (RFC 6570), the value that ``UriTemplateFormat`` reads, and its expansion, which
section 3.2.1's rules state where Appendix A's table does not. The template is held as its text,
its level and its names, and read again where it is expanded, which is a scan of a text that is
known to be one: a template read is no larger than its text, whatever it holds.
"""

import re
from collections.abc import Callable, Mapping, Sequence
from types import MappingProxyType
from typing import Any, cast, final

from ._errors import expansion_of
from ._frozen import Frozen, no_subclass, real
from ._octets import is_octets
from ._scan_template import Template, scan_template

DEFAULT_MAX_LENGTH = 8192
UPPER_BOUND = 65536

# The value of a variable: a string, a list of strings, or a map of strings in the order it
# expands in.
Value = str | Sequence[str] | Mapping[str, str]
Variables = Mapping[str, Value | None] | Callable[[str], Value | None]

_EXPRESSION = re.compile(r"\{[^}]*\}")
_NOT_ASCII = re.compile("[^\x00-\x7f]")
_NOT_UNRESERVED = re.compile(r"[^A-Za-z0-9\-._~]")
_NOT_RESERVED = re.compile(r"%[0-9A-Fa-f]{2}|[^A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=]")
_SURROGATE = re.compile("[\ud800-\udfff]")

# Appendix A's table: the first, the separator, whether the form is named, what an empty value is
# written as, and whether reserved characters pass.
_OPERATORS: Mapping[str, tuple[str, str, bool, str, bool]] = MappingProxyType(
    {
        "": ("", ",", False, "", False),
        "+": ("", ",", False, "", True),
        ".": (".", ".", False, "", False),
        "/": ("/", "/", False, "", False),
        ";": (";", ";", True, "", False),
        "?": ("?", "&", True, "=", False),
        "&": ("&", "&", True, "=", False),
        "#": ("#", ",", False, "", True),
    }
)


def _octets(match: re.Match[str]) -> str:
    return "".join(f"%{octet:02X}" for octet in match.group().encode("utf-8"))


def _reserved_octets(match: re.Match[str]) -> str:
    return match.group() if len(match.group()) == 3 else _octets(match)


class _Refused(Exception):
    """What the encoding of a value raises, for the expansion to name by the variable."""


def _encode(value: str, reserved: bool) -> str:
    """The value with each character that the operator does not pass percent-encoded as UTF-8."""
    if _SURROGATE.search(value) is not None:
        raise _Refused
    if reserved:
        return _NOT_RESERVED.sub(_reserved_octets, value)
    return _NOT_UNRESERVED.sub(_octets, value)


def _plain(value: object, name: str) -> str:
    if not real(value, str):
        raise TypeError(f"{name} must be a str, not {type(value).__name__}")
    # By ``str``'s own method, which a subclass cannot override.
    return str.__getitem__(value, slice(None))


def _value_of(given: object) -> str | list[str] | list[tuple[str, str]] | None:
    """The variable's value as one of the three kinds the expansion has, or None."""
    if given is None:
        return None
    if real(given, str):
        return _plain(given, "a variable")
    # Each kind told by the object's own type, which its ``__class__`` cannot claim.
    kind = type(given)
    if issubclass(kind, Mapping):
        mapping = cast(Mapping[object, object], given)
        pairs = [(_plain(k, "a name"), _plain(v, "a value")) for k, v in mapping.items()]
        return pairs or None
    if issubclass(kind, Sequence) and not is_octets(given):
        members = [_plain(member, "a member") for member in cast(Sequence[object], given)]
        return members or None
    raise TypeError(f"a variable must be a str, a list or a map, not a {type(given).__name__}")


def _expand_expression(body: str, at: int, variables: Variables) -> str:
    """One expression of a template known to be one, whose body begins at index ``at``."""
    operator = body[0] if body[:1] and body[0] in "+#./;?&" else ""
    first, separator, _, _, _ = _OPERATORS[operator]
    position = at + len(operator)
    out: list[str] = []
    defined = False
    for spec in body[len(operator) :].split(","):
        index = position
        position += len(spec) + 1
        prefix = 0
        explode = False
        name = spec
        if spec.endswith("*"):
            name, explode = spec[:-1], True
        elif ":" in spec:
            name, _, digits = spec.partition(":")
            prefix = int(digits)
        given = variables(name) if callable(variables) else variables.get(name)
        value = _value_of(given)
        if value is None:
            continue
        if prefix and not isinstance(value, str):
            raise expansion_of("PREFIX_OF_COMPOSITE", index)
        try:
            written = _variable(name, value, prefix, explode, operator)
        except _Refused:
            written = None
        if written is None:
            raise expansion_of("NOT_UNICODE", index)
        out.append(separator if defined else first)
        out.append(written)
        defined = True
    return "".join(out)


def _variable(
    name: str,
    value: str | list[str] | list[tuple[str, str]],
    prefix: int,
    explode: bool,
    operator: str,
) -> str:
    """What one defined variable expands to, after the operator's first or separator."""
    _, separator, named, empty, reserved = _OPERATORS[operator]
    if not isinstance(value, str):
        return _composite(name, value, named, explode, operator, separator, reserved)
    if not named:
        return _encode(value[:prefix] if prefix else value, reserved)
    if not value:
        return name + empty
    return f"{name}={_encode(value[:prefix] if prefix else value, reserved)}"


def _composite(
    name: str,
    value: list[str] | list[tuple[str, str]],
    named: bool,
    explode: bool,
    operator: str,
    separator: str,
    reserved: bool,
) -> str:
    pairs = isinstance(value[0], tuple)
    if not explode:
        members = [m for pair in value for m in pair] if pairs else value
        joined = ",".join(_encode(m, reserved) for m in members)  # type: ignore[arg-type]
        return f"{name}={joined}" if named else joined
    items = []
    for member in value:
        key, item = member if isinstance(member, tuple) else (name, member)
        if named or pairs:
            # Section 3.2.1: a pair's name is encoded as its value is, and an empty value is the
            # name alone but in form-style parameters.
            text = _encode(key, reserved) if pairs else key
            if not item:
                items.append(text + ("=" if operator in ("?", "&") else ""))
            else:
                items.append(f"{text}={_encode(item, reserved)}")
        else:
            items.append(_encode(item, reserved))
    return separator.join(items)


def _expand(text: str, variables: Variables) -> str:
    out: list[str] = []
    at = 0
    for expression in _EXPRESSION.finditer(text):
        out.append(_literal(text[at : expression.start()]))
        out.append(_expand_expression(expression.group()[1:-1], expression.start() + 1, variables))
        at = expression.end()
    out.append(_literal(text[at:]))
    return "".join(out)


def _literal(text: str) -> str:
    """A run of literals: a character beyond ASCII is written as the octets of its UTF-8."""
    return text if text.isascii() else _NOT_ASCII.sub(_octets, text)


@final
class UriTemplate(Frozen):
    """
    A URI Template of RFC 6570: its text, the lowest level of section 1.2 that holds it, and the
    names of its variables in the order of their first use. It is immutable and hashable, and equal
    by its text. A template is made by the reads of ``UriTemplateFormat``, and by nothing else.

    Attributes:
        level: 1 to 4.
        variables: The names, each once, as written: a percent-encoded triplet in a name is part
            of it.
    """

    __slots__ = ("_level", "_text", "_variables")

    _text: str
    _level: int
    _variables: tuple[str, ...]

    def __init_subclass__(cls, **kwargs: object) -> None:
        no_subclass(cls)

    def __init__(self, *args: object, **kwargs: object) -> None:
        raise TypeError("a UriTemplate is made by a read of a format, and by nothing else")

    @classmethod
    def _make(cls, text: str, scanned: Template) -> "UriTemplate":
        made = object.__new__(cls)
        object.__setattr__(made, "_text", text)
        object.__setattr__(made, "_level", scanned.level)
        object.__setattr__(made, "_variables", scanned.variables)
        return made

    @property
    def level(self) -> int:
        """The lowest level that holds the template, 1 to 4."""
        return self._level

    @property
    def variables(self) -> tuple[str, ...]:
        """The names of the variables in the order of their first use, each once."""
        return self._variables

    def expand(self, variables: Variables, /) -> str:
        """
        The template expanded as RFC 6570 section 3 says, with section 3.2.1's rules. A variable
        is a ``str``, a list or a tuple of ``str``, or a mapping of ``str`` to ``str`` in the
        order it expands in. A name that the mapping does not hold, a ``None``, an empty list and
        an empty map are each a variable that is not defined, and a function of a name answers the
        same. Expansion is unbounded: its time and its size follow the template and the values.

        Raises:
            UriTemplateExpansionError: for a prefix on a list or a map that has a member, or a
                lone surrogate in what is expanded.
            TypeError: if a value is of another type.
        """
        return _expand(self._text, variables)

    def __str__(self) -> str:
        return self._text

    def __repr__(self) -> str:
        # The read that makes it, as 1.0.0's ``UriTemplate.parse(…)`` was: it evaluates to an
        # equal template where the format of no option reads it, as 1.0.0's did.
        return f"UriTemplateFormat.STANDARD.read({self._text!a})"

    def __eq__(self, other: object) -> bool:
        if type(other) is not UriTemplate:
            return NotImplemented
        return self._text == other._text

    def __hash__(self) -> int:
        return hash((UriTemplate, self._text))

    def __reduce__(self) -> tuple[Any, ...]:
        return _remake, (self._text,)


def _remake(text: str) -> UriTemplate:
    """A pickle's template, read again with no limit but the grammar's own."""
    scanned = scan_template(text)
    if not isinstance(scanned, Template):
        raise ValueError("the pickle holds no URI Template")
    return UriTemplate._make(text, scanned)
