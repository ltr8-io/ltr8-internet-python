# ltr8-internet-python

`ltr8-internet` reads and writes the identifiers of a network, strictly, and says why and where it
refuses a text:

- IPv4 and IPv6 addresses ([RFC 3986](https://www.rfc-editor.org/rfc/rfc3986) section 3.2.2, [RFC
  4291](https://www.rfc-editor.org/rfc/rfc4291) section 2.2, written by [RFC
  5952](https://www.rfc-editor.org/rfc/rfc5952) section 4), CIDR networks ([RFC
  4632](https://www.rfc-editor.org/rfc/rfc4632)), and EUI-48 and EUI-64 addresses;
- host names, judged by [RFC 1123](https://www.rfc-editor.org/rfc/rfc1123) and IDNA2008 (RFC 5890 to
  5894) with Punycode ([RFC 3492](https://www.rfc-editor.org/rfc/rfc3492)), hosts, and hosts with a
  port;
- URI references ([RFC 3986](https://www.rfc-editor.org/rfc/rfc3986)), IRI references ([RFC
  3987](https://www.rfc-editor.org/rfc/rfc3987)), and URI Templates, read and expanded ([RFC
  6570](https://www.rfc-editor.org/rfc/rfc6570));
- mailboxes ([RFC 5322](https://www.rfc-editor.org/rfc/rfc5322) `addr-spec`, with [RFC
  6531](https://www.rfc-editor.org/rfc/rfc6531)'s internationalized form).

Where the standard library has a type for a value, the library answers with it: an address is an
`ipaddress.IPv4Address` or `IPv6Address`, and a network an `IPv4Interface`, `IPv6Interface`,
`IPv4Network` or `IPv6Network`. The standard library reads loosely, so the library reads the text
itself, and builds the host's type from its octets. A host name, a reference, a mailbox, a template
and a host with a port have no host type, and are the library's own. A read takes a `str`, or its
UTF-8 as `bytes`, a `bytearray` or a `memoryview`, but a template's, which takes a `str` alone.

It is the Python port of the ltr8-internet project, whose hub is
[ltr8-io/ltr8-internet](https://github.com/ltr8-io/ltr8-internet). Every port reads and refuses
alike, by the project's conformance suite. The documentation of the ltr8 libraries is published at
https://ltr8.io.

## Requirements

- Python 3.12 or later.
- Two dependencies, of the same family:
  - `ltr8-unicode-units>=1.0,<2`, from PyPI, which counts and compares the lengths of a text and
    its UTF-8 octets;
  - `ltr8-unicode-identifier>=1.1,<2`, from PyPI, whose tables of the Unicode properties judge a
    host name.
- Typed: the package carries `py.typed`, and its own types pass `mypy --strict`.

The package is `ltr8-internet`:

```
pip install ltr8-internet
```

It is imported as `ltr8.internet`, and `ltr8` is a namespace package that other ltr8 libraries
share.

## A first look

Each type is read and written by a format: an object made of its options, which does not change.
Each format's `STANDARD` is the one of no option.

```python
from ltr8.internet import Ipv6AddressFormat

V6 = Ipv6AddressFormat.STANDARD
address = V6.read("2001:DB8::1")  # an ipaddress.IPv6Address
assert V6.write(address) == "2001:db8::1"
assert V6.read_value("2001:DB8::1", hex) == "0x20010db8000000000000000000000001"
```

```python
from ltr8.internet import (
    EuiFormat,
    HostNameFormat,
    HostPortFormat,
    UriTemplateFormat,
    parse_ipv4_network,
)

name = HostNameFormat.STANDARD.read("bücher.example")
assert name.ascii == "xn--bcher-kva.example" and name.unicode == "bücher.example"

host_port = HostPortFormat.STANDARD.read("[2001:db8::1]:8080")
assert host_port.port == 8080 and HostPortFormat.STANDARD.write(host_port) == "[2001:db8::1]:8080"
assert not HostPortFormat(min_port=1024).is_valid("example.com:80")

EUI = EuiFormat.STANDARD
assert EUI.read("00:1A:2b:3c:4d:5e") == bytes.fromhex("001a2b3c4d5e")
assert EUI.write(bytes.fromhex("001a2b3c4d5e")) == "00-1A-2B-3C-4D-5E"
assert HostNameFormat.STANDARD.read("bücher.example".encode()) == name

interface = parse_ipv4_network("10.1.2.3/8")  # keeps the host bits: an IPv4Interface
assert str(interface) == "10.1.2.3/8"

template = UriTemplateFormat.STANDARD.read("{+base}/users{?name,page}")
assert template.level == 3 and template.variables == ("base", "name", "page")
assert template.expand({"base": "https://example.com", "name": "a b"}) == (
    "https://example.com/users?name=a%20b"
)
```

A refusal says why and where. A refusal of the caller's own is given to the format, and answers
the exception that a refused read raises; it is handed the very text the read was given, its range,
the format, and why:

```python
from ltr8.internet import (
    HostNameFormat,
    HostPortFormat,
    InternetSyntaxError,
    Ipv4AddressFormat,
    IriFormat,
)

URI = IriFormat(grammar="uri")
try:
    URI.read("http://example.com/a b")
except InternetSyntaxError as error:
    assert (error.reason, error.index) == ("CHARACTER", 20)
    assert str(error) == "the character at index 20 cannot stand in its component"

# An option that narrows the grammar refuses as syntax, at the place it refuses.
try:
    HostNameFormat(refuse_idn=True).read("www.bücher.example")
except InternetSyntaxError as error:
    assert (error.reason, error.index) == ("INTERNATIONALIZED_LABEL", 4)


class Refusal:
    def syntax(self, text, pos, endpos, fmt, reason, index):
        return ValueError(f"no address: {reason} at {index}")

    def constraint(self, text, pos, endpos, fmt, constraint):
        return ValueError(f"refused by {constraint}")


mine = Ipv4AddressFormat(within=["10.0.0.0/8"], read_refusal=Refusal())
try:
    mine.read("192.0.2.1")
except ValueError as error:
    assert str(error) == "refused by WITHIN"


# A host and port's syntax is handed the host's reason, last, under the format's refuse_idn.
class HostPortRefusal:
    def syntax(self, text, pos, endpos, fmt, reason, index, host):
        return ValueError(f"no host and port: {reason} at {index}, for {host}")

    def bound(self, text, pos, endpos, fmt, constraint, port, bound):
        return ValueError(f"refused by {constraint}")


try:
    HostPortFormat(read_refusal=HostPortRefusal()).read("xn--zz:80")
except ValueError as error:
    assert str(error) == "no host and port: HOST at 0, for NOT_AN_A_LABEL"
try:
    HostPortFormat(refuse_idn=True, read_refusal=HostPortRefusal()).read("xn--zz:80")
except ValueError as error:
    assert str(error) == "no host and port: HOST at 0, for INTERNATIONALIZED_LABEL"
```

## The public surface

Every public name is imported from `ltr8.internet`, and every module in it but `__init__` is
private. Each public class names `ltr8.internet` as its module, a format's `ReadRefusal` and
`WriteRefusal` among them: `ltr8.internet.IriFormat.ReadRefusal`. A text, a value and a
refusal's arguments are positional only, and each option is by keyword.

| What | Names |
|---|---|
| The formats | `Ipv4AddressFormat`, `Ipv6AddressFormat` (`within`, `excluding`); `Ipv4NetworkFormat`, `Ipv6NetworkFormat` (`min_prefix`, `max_prefix`, `within`, `excluding`); `EuiFormat` (`width`, `'eui48'` or `'eui64'`); `HostNameFormat` (`refuse_idn`); `HostFormat`; `HostPortFormat` (`refuse_idn`, `refuse_no_port`, `min_port`, `max_port`); `MailboxFormat` (`allow_dot_atom_domain`, `allow_internationalized`, `min_length`, `max_length`); `IriFormat` (`grammar`, `'iri'` or `'uri'`, `min_length`, `max_length`, `schemes`, `refuse_relative`, `refuse_fragment`); `UriTemplateFormat` (`min_length`, `max_length`, `max_level`). Each also takes `read_refusal` and `write_refusal`, and has `STANDARD` |
| A read | `fmt.read(text, /, pos=0, endpos=sys.maxsize)`, of the format's type, of a `str` or of octets, the type `Octets`, which `parse_ipv4_network` and `parse_ipv6_network` take too; `read_str`, the text as given, judged; `read_value(text, value, /, pos, endpos)`, a value of the caller's from the parts; `try_read`, `try_read_str`, `try_read_value`, with `None` in place of a refusal; `is_valid`. An EUI's `read` answers `bytes`, and `read_int` and `try_read_int` its `int` |
| A write | `fmt.write(value, /)`, a `str`; `write_str(text, /)`, the caller's text as given; `write_value(...)` of the parts that `read_value` is handed, for an address, a network and an EUI; an EUI's `write_int`; each with `is_writable`, `is_writable_str`, `is_writable_value`, `is_writable_int` |
| A refusal of the caller's own | each format's `ReadRefusal` and `WriteRefusal`, the methods each needs; the library's, `DEFAULT_READ_REFUSAL` and `DEFAULT_WRITE_REFUSAL` |
| A network with its host bits | `parse_ipv4_network`, `parse_ipv6_network`, their `try_parse_` and `is_` forms, which answer an `IPv4Interface` or `IPv6Interface`; `network_text`, which writes one |
| An address written, held to no format | `address_text` |
| A host name | `HostName` (`ascii`, `unicode`) |
| A host | the type `Host` is a `HostName`, an `IPv4Address` or an `IPv6Address` |
| A host and port | `HostPort` (`host`, `port`) |
| Punycode and IDNA | `decode_punycode`, `try_decode_punycode`, `encode_punycode`, `PunycodeError`, `PunycodeLimitError`, `idna_property`, `idna_character_violation`, `idna_has_right_to_left`, `idna_bidi_violation` |
| A reference | `Iri` (`scheme`, `userinfo`, `host`, `host_kind`, `port`, `path`, `query`, `fragment`, `is_relative`) |
| A URI Template | `UriTemplate` (`level`, `variables`, `expand`) |
| A mailbox | `Mailbox` (`local_part`, `domain`) |
| The types of a reason and a constraint | `AddressReason`, `NetworkReason`, `EuiReason`, `HostReason`, `PunycodeReason`, `PunycodeLimit`, `IriReason`, `MailboxReason`, `UriTemplateReason`, `ExpansionReason`, `HostPortReason`, `Constraint`, `InternetTextReason`, each a `Literal` of the codes. A minor version may add a reason or a constraint; a caller that matches every one keeps a default arm. `Octets`, the octets a read takes |
| A refusal | `InternetError`, `InternetSyntaxError`, `InternetConstraintError`, and each type's `...SyntaxError` and `...ConstraintError`; the base of a type's two, `AddressParserError`, `NetworkParserError`, `HostParserError`, `HostPortParserError`, `IriParserError`, `MailboxParserError` and `UriTemplateParserError` (an EUI has none); `PunycodeError`, which a `PunycodeSyntaxError` or a `PunycodeLimitError` is; `UriTemplateExpansionError`; `InternetTextError`, a value that no text of the form spells |

A format is immutable, hashable, equal to another of the same resolved options and the same
refusals, and it pickles where its refusals do. Make one, keep it, and share it between threads.

A refusal of the caller's is any object with the methods, called by position, each answering the
exception to raise; a format refuses one that lacks a method with a `TypeError` when it is made.
Each method of a `ReadRefusal` is handed the very object the read was given, its range, held to the
text, and the format, then why:

| Method | Handed after `(text, pos, endpos, fmt)` | Of |
|---|---|---|
| `syntax` | `reason, index` | every format, and the four options that narrow a read: a host name's and a host and port's `refuse_idn`, a host and port's `refuse_no_port`, a reference's `refuse_relative` and `refuse_fragment` |
| `syntax` | `reason, index, host`, the host's reason for `HOST` and `HOST_TOO_LONG`, read under the format's `refuse_idn`, or `None` | a host and port |
| `constraint` | `constraint` | an address's and a network's `WITHIN` and `EXCLUDING` |
| `constraint` | `constraint, scheme_end`, the index past the scheme, or `None` where there is none | a reference's `SCHEMES` |
| `bound` | `constraint, figure, bound` | a network's `MIN_PREFIX` and `MAX_PREFIX` of its prefix length, a host and port's `MIN_PORT` and `MAX_PORT` of its port, a template's `MAX_LEVEL` of its level |
| `host_bits` | `prefix_length` | a network's `ZERO_HOST_BITS` |
| `length` | `constraint, count, bound`, the count of code points | a mailbox's, a reference's and a template's `MIN_LENGTH` and `MAX_LENGTH` |

A host and port's `syntax` is handed the host's reason, last, so that a caller's refusal can say
why the host was refused without reading the text again: `xn--zz:80` is `HOST` at 0 with
`NOT_AN_A_LABEL` where `refuse_idn` is unset, and with `INTERNATIONALIZED_LABEL` where it is set.
`HOST_TOO_LONG` is handed `NAME_TOO_LONG`, and every other reason `None`. The library's own
refusal makes its `__cause__` of it, and raises a `ValueError` for one that does not fit the
reason.

A `WriteRefusal` has the same methods, each handed the text written, then the format and why, and
`length(fmt, constraint, count, bound)` is handed no text. A write of a value refused for a reason a
read gives is refused as the read of the text it would have written: `syntax` is handed that text
and the index its read gives, as a host name's and a host and port's `write` under `refuse_idn`
and `refuse_no_port` are. Its `unwritable(fmt, reason)`, of an
`InternetTextReason`, is handed nothing of the value: an IPv6 address with a zone identifier
(`SCOPED_ADDRESS`), an EUI of another width than the format's (`EUI_WIDTH`), and the parts of a
network whose prefix length is past its family's width (`PREFIX_LENGTH`). `CODE_POINT` is no
format's: `encode_punycode` raises it. The library's refusals
raise a `...SyntaxError`, a `...ConstraintError` or an `InternetTextError`, and are named
`DEFAULT_READ_REFUSAL` and `DEFAULT_WRITE_REFUSAL` of the format.

A write answers a text that the format reads back to an equal value, and judges it as the read
does: a value that the format's options refuse is not written. `write_str` writes the caller's text
as given, where the format reads it.

The hub's `docs/surface.md` gives each name in each language.

## What the formats replace

The parsers, the statics that read, and each value's `parse`, `try_parse` and `is_valid` are
removed, and each type is read and written by its format. Each removed name has its equal:

| 1.0.0 | Now |
|---|---|
| `parse_ipv4`, `try_parse_ipv4`, `is_ipv4` | `Ipv4AddressFormat.STANDARD`'s `read`, `try_read`, `is_valid` |
| `parse_ipv6`, `try_parse_ipv6`, `is_ipv6` | `Ipv6AddressFormat.STANDARD`'s `read`, `try_read`, `is_valid` |
| `IPv4AddressParser(...)`, `IPv6AddressParser(...)` | `Ipv4AddressFormat(...)`, `Ipv6AddressFormat(...)` |
| `IPv4NetworkParser(...)`, `IPv6NetworkParser(...)` | `Ipv4NetworkFormat(...)`, `Ipv6NetworkFormat(...)` |
| `parse_eui48`, `try_parse_eui48`, `is_eui48`, `eui48_text` | `EuiFormat.STANDARD`'s `read`, `try_read`, `is_valid`, `write`; `read_int` and `write_int` of an `int` |
| `parse_eui64`, `try_parse_eui64`, `is_eui64`, `eui64_text` | the same of `EuiFormat(width="eui64")` |
| `HostName.parse`, `try_parse`, `is_valid`, `HostNameParser(...)` | `HostNameFormat.STANDARD`'s `read`, `try_read`, `is_valid`; `HostNameFormat(...)` |
| `parse_host`, `try_parse_host`, `is_host`, `host_text` | `HostFormat.STANDARD`'s `read`, `try_read`, `is_valid`, `write` |
| `HostPort.parse`, `try_parse`, `is_valid`, `HostPortParser(...)` | `HostPortFormat.STANDARD`'s `read`, `try_read`, `is_valid`; `HostPortFormat(...)` |
| `Mailbox.parse`, `try_parse`, `is_valid`, `MailboxParser(...)` | `MailboxFormat.STANDARD`'s `read`, `try_read`, `is_valid`; `MailboxFormat(...)` |
| `parse_iri`, `try_parse_iri`, `is_iri`, `IriParser(...)` | `IriFormat.STANDARD`'s `read`, `try_read`, `is_valid`; `IriFormat(...)` |
| `parse_uri`, `try_parse_uri`, `is_uri`, `UriParser(...)` | the same of `IriFormat(grammar="uri")` |
| `UriTemplate.parse`, `try_parse`, `is_valid`, `UriTemplateParser(...)` | `UriTemplateFormat.STANDARD`'s `read`, `try_read`, `is_valid`; `UriTemplateFormat(...)` |
| `parser.parse`, `try_parse`, `is_valid` | `fmt.read`, `try_read`, `is_valid` |
| `parser.violation(value)` | `fmt.is_writable(value)`, and `fmt.write(value)`, which raises the refusal |
| `str(value)` of a `HostName`, `HostPort`, `Mailbox`, `Iri`, `UriTemplate` | unchanged, and held to no format; `fmt.write(value)` is held to the format's options |
| `repr(value)`, `HostName.parse('a.b')` | `HostNameFormat.STANDARD.read('a.b')`, and the same of a `Mailbox`, a `UriTemplate` and a `HostPort`'s host |
| `HostNameParser(allow_idn=False)`, `HostPortParser(allow_idn=False, allow_no_port=False)`, `IriParser(allow_relative=False, allow_fragment=False)`, and the same of `UriParser` | `HostNameFormat(refuse_idn=True)`, `HostPortFormat(refuse_idn=True, refuse_no_port=True)`, `IriFormat(refuse_relative=True, refuse_fragment=True)`; an option left unset, `None` or `False` admits what the standard admits, as the old ones did unset or `True` |
| the constraints `ALLOW_IDN`, `ALLOW_NO_PORT`, `ALLOW_RELATIVE` and `ALLOW_FRAGMENT`, of a `HostNameConstraintError`, a `HostPortConstraintError` and an `IriConstraintError` | the syntax reasons `INTERNATIONALIZED_LABEL` of a `HostSyntaxError`, `HOST` of a `HostPortSyntaxError`, with the name's `INTERNATIONALIZED_LABEL` as its `__cause__`, `MISSING_PORT` of one, and `MISSING_SCHEME` and `FRAGMENT` of an `IriSyntaxError`, each at an index; `HostNameConstraintError` is gone, and a `HostParserError` is a `HostSyntaxError` alone |
| `IriConstraintError`, `MailboxConstraintError`, `UriTemplateConstraintError`: `args` of three, `(message, constraint, bound)` | `args` of four, `(message, constraint, bound, count)`: code that unpacks three unpacks four, or reads `error.bound` and `error.count` |
| `AddressConstraintError`, `NetworkConstraintError`, `HostPortConstraintError`: `args` of two, `(message, constraint)`, and no `bound` | `args` of three, `(message, constraint, bound)`: code that unpacks two unpacks three, or reads `error.constraint` and `error.bound` |
| `encode_punycode` of a lone surrogate: a plain `ValueError`, `args` `('the text holds a lone surrogate',)` | an `InternetTextError`, `args` `('the text holds a lone surrogate', 'CODE_POINT')`: code that unpacks one reads `error.args[0]`, or `error.reason` |
| `network_text` of a network whose prefix length is outside 0 to the family's width, which only a value set past its constructor holds: written, as `10.0.0.0/33` | a `ValueError` |
| `eui48_text`, `eui64_text` of a `memoryview` of wider items, written in the host's byte order, or of no one run | a `TypeError` from `write` and `is_writable`, as from a read: code writes `bytes` of the octets meant |

Kept, since no format's call equals them: `parse_ipv4_network`, `parse_ipv6_network`, their
`try_parse_` and `is_` forms, and `network_text`, which read and write a network's host bits where
a format refuses them; and `address_text`.

## Rules a newcomer meets

- **A read takes `(text, /, pos=0, endpos=sys.maxsize)`**, as `re` takes a range, and an index
  counts from the whole text's start, in code points. The range is copied once, and a text is never
  read beyond `endpos`.
- **A refusal is a `ValueError`** with a `reason` and an `index`, and nothing of the text: not the
  text, not a character of it. `index` is an `int`, and is `None` for the four reasons that name no
  place: `NAME_TOO_LONG`, `HOST_TOO_LONG`, `LOCAL_PART_TOO_LONG` and `DOMAIN_TOO_LONG`. A
  format's option refuses with an `...ConstraintError` that names the `constraint`, but for the
  four that narrow the grammar, `refuse_idn`, `refuse_no_port`, `refuse_relative` and
  `refuse_fragment`, which refuse with a `...SyntaxError` of a reason, at an index, in its place in
  the read. `try_read` answers `None` for either, and `is_valid` answers whether; neither raises,
  nor calls a refusal.
- **A constraint error's `bound` is the figure of the option that was broken**, an `int`, the
  caller's own or the default, and never the figure read from the text: a network's `min_prefix`
  or `max_prefix`, a host and port's `min_port` or `max_port`, a template's `max_level`, and a
  length's `min_length` or `max_length`, beside its `count`. It is `None` for a constraint with no
  such figure: `WITHIN`, `EXCLUDING`, `SCHEMES` and `ZERO_HOST_BITS`. A caller's `bound` is handed
  the figure found beside it, which the library's error holds nowhere. A host and port of `a:5`,
  under `min_port=10`, is a `HostPortConstraintError` of `MIN_PORT` whose `bound` is 10.
- **A boolean option is off when unset**, and off is the standard's reading: an `allow_` option
  admits what the standard refuses, and a `refuse_` option refuses what it admits. `None` is unset.
- **A format is made of its options, by keyword, and does not change.** Two formats of the same
  resolved options are equal, hash alike, and pickle: `IriFormat(max_length=8192)` is
  `IriFormat()`. Options that admit nothing raise a `ValueError` (a `TypeError` for the wrong type,
  `None` for a boolean among them) when the format is made.
- **A value function is handed the parts by position**, once, and only for a text that is read. A
  function that answers `None` is a `TypeError`, since `None` is the answer of `try_read_value`.
- **No class of the library is subclassed**, and a value (`HostName`, `Iri`, `Mailbox`,
  `UriTemplate`) is made by a read alone.
- **Octets are read as their UTF-8, in place, and an index counts octets.** Each maximal subpart
  of a sequence that is no UTF-8 (the Unicode Standard, section 3.9) reads as one character that no
  format admits, as a lone surrogate is, and is refused where one would be, at its first octet. A
  length counts each such subpart as one code point. The range is decoded once, after its size
  is judged against a bound where the format has one, and the octet index of a refusal is found
  only where a read refuses. `read_str` of octets answers the `str` they are. A `memoryview` of
  one-octet items of another format, or of more dimensions, is read as its octets; one of wider
  items, or not one run, is a `TypeError`. An EUI's `write` takes a view as a read does.
- **A caller's object is told by its own type**, never by what its `__class__` claims, and is read
  through the built-in type's own methods and buffer: a subclass of `str`, `bytes`, `bytearray` or
  `int` is read as the plain value, and none of its own methods is asked, its `__buffer__` among
  them. An `ipaddress` value is written by what it holds: its bits and zone are read from the host's
  slots, and a network's or an interface's fields from the instance dict the host's class gives it,
  by `dict`'s own items. A subclass's `__getattribute__`, properties, `__dict__`, `__eq__`,
  `__hash__`, `__repr__` and `__str__` are never asked, nor the host's own `int()`, `scope_id`,
  `prefixlen` and `max_prefixlen`, which look the slot up on the value. The bits and the prefix
  length are read as plain `int`s, and a value that holds none, made past its constructor by
  `object.__new__`, is a `TypeError`, as one that holds no `int` is. A `HostPort` compares and
  hashes an address by its family and bits, and shows it as `IPv4Address('1.2.3.4')`, of its text.
  The one exception is the host's: the view of a `bytearray` subclass is `bytearray`'s own, but the
  host calls the subclass's `__release_buffer__` as the read releases it. What that raises goes to
  `sys.unraisablehook`, the view is released all the same, and the read answers as it would have.
- **A released `memoryview` is the host's `ValueError`**, `operation forbidden on released
  memoryview object`, from a read, a quiet read, a check and a write alike: a caller's fault, as a
  wrong type is, and no refusal of the library's. `try_read` and `is_valid` raise it.
- **A zone identifier is refused** wherever a value is taken. `IPv6Address("fe80::1%eth0")` and
  `IPv6Network("fe80::%eth0/64")` are valid `ipaddress` values: a format's write refuses them as
  unwritable, and `address_text`, `network_text`, `HostPort` and the networks of a format's options
  raise a `ValueError` for them. No text with a zone is read.
- **An interface is no address.** `IPv4Interface("1.2.3.4/8")` is an `IPv4Address` to `ipaddress`,
  and `address_text`, `HostPort` and a format's write raise a `TypeError` for it, rather than drop
  its length.
- **A host name is lower case, and only ASCII's letters are folded.** The Kelvin sign is refused,
  not read as `k`. A label is an LDH label, an A-label, or a U-label in NFC, whose characters RFC
  5892 permits by the Unicode of the host, in the context RFC 5892 Appendix A gives, under RFC
  5893's Bidi rule. `HostName.ascii` and `.unicode` are both lower case.
- **Template variables** are a `str`, a `list` or `tuple` of `str`, or a `Mapping` of `str` to
  `str` whose order is the order of expansion. `None`, a name the mapping lacks, an empty list and
  an empty map are undefined. A function of a name may stand in place of the mapping. A `bool`, an
  `int` or a `bytes` is a `TypeError`.

## Where the standard library differs

The library reads what `ipaddress` does not, and refuses what it takes; each claim is run by
`tests/test_library.py`.

| Text | `ipaddress` | This library |
|---|---|---|
| `fe80::1%eth0` | an `IPv6Address` with a `scope_id` | refused: a zone identifier is no part of any format here |
| `10.0.0.0`, as a network | `IPv4Interface` takes it as `/32` | refused: the slash is the form |
| `10.0.0.0/255.0.0.0`, `10.0.0.0/0.255.255.255` | takes a netmask and a hostmask | refused: only a prefix length |
| `10.0.0.0/08`, `2001:db8::/032` | takes a leading zero in the length | refused |
| `10.0.0.1/8` | `IPv4Network` refuses host bits | read by `parse_ipv4_network`: an `IPv4Interface`, which holds them; a network format asks for none and answers `IPv4Network` |
| `::ffff:1.2.3.4` written | by the host's version | always `::ffff:1.2.3.4`, and `64:ff9b::102:304` for the rest, as RFC 5952 writes it |

`urllib.parse` splits a reference and judges none of it, `email.utils` reads a display name beside
the address, and the `idna` codec of the standard library is IDNA2003's. None of them is used.

## The limits

A type of a variable length has a default maximum that a caller raises to an upper bound of eight
times it. Lengths are in code points of the text, a lone surrogate counting one as any code point
does, and are judged before any character is read. A standard's own limits stay in octets, as its
RFC states them: a label's 63, a name's 253 and a local part's 64. A text past a length option is
refused with an `InternetConstraintError` of `MIN_LENGTH` or `MAX_LENGTH`, whose `bound` is the
length it was held to, an `int` of code points, whose `count` is the length of the text, of the
text read or the text a write would have written, and whose message states the bound, as `the text
is longer than max_length, 8192 code points`. It is told from a malformed text by its class. Only
the constraint errors of a reference, a URI Template and a mailbox carry `count`, and it is `None`
for every constraint of theirs but a length. The other formats have no length constraint, and
their constraint errors carry `bound` alone. A refusal holds nothing of the text. A host name's
253 octets and a local part's 64 are syntax, refused with a reason and no index, and carry no
count.

A limit is a refusal of its own, which no option moves. The one limit of this library is Punycode's
`TOO_LONG`: a `PunycodeLimitError` has `limit`, `bound` (256) and `index`, which is `None` for a
text written. It is no `PunycodeSyntaxError`, and `PunycodeError` is the base of both.
`encode_punycode` judges a text in the hub's order: more than 256 code points, then a lone
surrogate, before any of it is encoded, then a Punycode of more than 256. A lone surrogate has
Punycode, but every read refuses the code point it decodes to, so it is not written: an
`InternetTextError` of `CODE_POINT`.

| Type | Default maximum | Upper bound | Judged by |
|---|---|---|---|
| URI reference, IRI reference | 8,192 code points | 65,536 | `IriFormat`: `max_length`, and `min_length` |
| URI Template | 8,192 code points | 65,536 | `UriTemplateFormat`: `max_length`, and `min_length` |
| Mailbox with `allow_dot_atom_domain` | 1,024 code points | 8,192 | `MailboxFormat`: `max_length`, and `min_length` |
| Punycode | 256 code points | 256 | fixed: a `PunycodeLimitError` of `TOO_LONG` at the start of the range; written, `encode_punycode` raises it with no index |
| Host name | 253 octets as A-labels, 63 in a label | none | `NAME_TOO_LONG`, `LABEL_TOO_LONG` |
| Mailbox local part | 64 octets of UTF-8 | none | `LOCAL_PART_TOO_LONG` |

A caller who needs a longer reference raises the default, to 65,536 at the most:

```python
from ltr8.internet import IriFormat

LONG = IriFormat(max_length=20_000)
assert LONG.is_valid("a" * 20_000)
assert not LONG.is_valid("a" * 20_001)
```

A text past the upper bound is read by a reader of the caller's own, and the library does not read
it.

`min_length` is judged before `max_length`. A `max_length` of 0 is a limit for a reference and a
template, whose text may be empty, and a mailbox's is at least 1. The length options of a mailbox
without `allow_dot_atom_domain` are refused when the format is made. A write is held to the lengths
as a read is.

**Template expansion is unbounded.** `UriTemplate.expand` takes the values the caller gives and
writes what they come to: a template of 2,000 expressions over a value of 5,000 characters writes
10,000,000. The library adds no limit that the hub's contract does not have, and the caller bounds
the values.

## What a read costs

Every read is linear in its text. `python scripts/measure.py` searches the shapes below at two
sizes and fails where a shape is over its budget or not linear; no test reads a clock. The figures
are from one machine, CPython 3.12, and a host name is the dear one: each character that is not
ASCII is judged by the Unicode data of the host, and no limit of this library bounds a name's text.

| Read | Dearest text found | Time per character | Peak memory |
|---|---|---|---|
| Host name | labels of a letter and a zero width joiner | 2.4 microseconds | under 1 times the text |
| Host name | labels of non-ASCII letters, `u.u.u` | 2.0 microseconds | under 1 times the text |
| Host name | labels of the contextual rules A.7 and A.8 | 1.3 microseconds | under 1 times the text |
| Host name | labels that begin `xn--` | 0.5 microseconds | under 1 times the text |
| Host name | a fault at the very end | 0.2 microseconds | under 1 times the text |
| Host and port | a host name of non-ASCII labels, read whole before the port | 2.1 microseconds | 0.7 times the text |
| Reference, IRI | percent-encoded octets | 0.06 microseconds | 1.0 times the text |
| URI Template | a list of expressions | 0.25 microseconds | under 1 times the text |
| URI Template | 1,366 to 2,731 distinct two-character names | 0.14 microseconds | 42.5 times the text |
| Mailbox | local and domain dot atoms | 0.08 microseconds | 1.1 times the text |
| Mailbox | an internationalized domain, read whole before `DOMAIN_TOO_LONG` | 2.1 microseconds | under 1 times the text |
| `idna_character_violation` | one label of a joining letter, 50 transparent marks, a zero width non-joiner and 50 more, repeated | 1.8 microseconds | under 1 times the text |
| `idna_character_violation` | one label of 80,000 characters of rule A.7 | 0.7 microseconds | under 1 times the text |
| Host name, of octets | labels of non-ASCII letters, `u.u.u`, as UTF-8 | 1.7 microseconds | 3 times the text |
| Reference, of octets | octets that are no UTF-8, each a maximal subpart | 0.01 microseconds | 2.5 times the text |
| Host name, EUI, host and port, of octets | their own U+FFFD beside subparts, 100,000 octets | under 0.01 microseconds | 4 times the text |
| Network, of octets | subparts to a fault at the end, whose index is found among the octets | 0.05 microseconds | 4 times the text |
| Address, network, EUI, Punycode | a long text | under 0.1 microseconds | under 1 times the text |

A template keeps each distinct name as a `str` of its own, so its memory is by the count of names:
a name of two characters costs about 130 octets for three characters of the text.

A text of a megabyte that is a host name of such labels takes about 2.4 seconds to read. A host
name that is past 253 octets is refused only after the whole text is read, since a fault later in
the text is the one reported. A caller that takes names from an untrusted source limits the text
first. A read of a range copies the range alone:
`Ipv4AddressFormat.STANDARD.read(huge, 10_000_000, 10_000_007)` allocates under 4 KiB.

## Conformance

The tests read the project's conformance suite at the hub commit that `SUITE_PIN` names: 9,493
cases of 41 files, written to version 3 of the case format. The port lacks no capability, and runs
every case: the 1,543 of octets, the 123 of a lone surrogate, which a `str` holds, the 25 that name
a network of the other family in an option, which the format refuses, the 20 of a prefix of a list
or a map, the 15 of an option below 0, which Python's `int` holds, and the 1,232 that write a
value, 358 of them under options and 238 refused. Every refusal for a length is held to its count
and its bound, the 167 that state a count among them. Each case is asked of the format of its
options, of `STANDARD` where it sets none and the format has one, and of one made with refusals of
the reader's own, through every read: to the value, to what a value function is handed, to an
EUI's `int`, and of the text as given; of the read that answers `None`, of the one that answers
whether, of a range of a larger text, and of the text's UTF-8 as octets, but for a URI Template and
Punycode, whose reads take a `str`; of the write of the text as given, and of every write and its
check. A network that keeps its host bits is asked of `parse_ipv4_network`, `parse_ipv6_network`
and their kin, Punycode of `decode_punycode`, `try_decode_punycode` and `encode_punycode`, and an
expansion of `UriTemplate.expand`. The suite's reader is the one every Python port of the family
copies, and a wrong answer planted in a copy of the cases, or in the library's refusals, is shown
to fail it.

## Unicode

What turns on Unicode follows the host's version, and no version is fixed. A host name is judged by
the tables of `ltr8-unicode-identifier` and by `unicodedata`:

| Python | Unicode |
|---|---|
| 3.12 | 15.0 |
| 3.13 | 15.1 |
| 3.14 | 16.0 |
| 3.15 | 17.0 |

The oldest version the library judges by is 15.0, of Python 3.12, the oldest it installs on. Two
hosts of different versions part on a code point that is assigned between them, and on the few
characters a version changed: U+1171E, which 16.0 made a spacing mark, and U+1B3A, U+1B3C and
U+1B42, whose Bidi_Class 18.0 changed. The library passes the suite on each of these. The hub's
suite states a floor of Unicode 6.3 and a ceiling of 15.1: every case answers alike in each version
between them.

## Building

```
python -m pip install --group dev    # pip 25.1 or later
python -m pip install -e .           # the two dependencies, which mypy and the tests import
ruff check
ruff format --check
mypy
scripts/fetch-suite.sh               # fetches the project's conformance suite into .suite/
pytest
python scripts/measure.py            # the figures of What a read costs
python -m build
twine check --strict dist/*
scripts/smoke.sh                     # installs the wheel into a fresh environment and imports it
```

## Issues and contributions

This library is the Python port of the ltr8-internet project, whose hub is
[ltr8-io/ltr8-internet](https://github.com/ltr8-io/ltr8-internet). Every port at the same
`MAJOR.MINOR` has the same surface and gives the same answers; the patch is each port's own.

A problem with this library is reported at the hub's
[issues](https://github.com/ltr8-io/ltr8-internet/issues). Pull requests are not accepted here: the
ports must stay in conformance, so a change is made by the project across every port at once, from
an issue at the hub. The hub's
[CONTRIBUTING.md](https://github.com/ltr8-io/ltr8-internet/blob/main/CONTRIBUTING.md) gives the
policy in full.

## Origin

This port was written from the hub's documents, its conformance suite, and the text of the RFCs
above. Like every port of the project, it knows nothing of TSON and is useful without it.

## Licence

Copyright (c) 2026, [Litterat Pty Ltd](https://litterat.io).

Apache License 2.0; see [LICENSE](https://github.com/ltr8-io/ltr8-internet-python/blob/main/LICENSE).
