# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## 1.1.0 - YYYY-MM-DD

The parsers become formats, each of which reads its type and writes it
(ltr8-io/ltr8-io-standards#99). Against 1.0.0 it removes released names. Every answer of a read of
a `str` is the answer 1.0.0 gave, but the count a length refusal now carries, and the four options
that 1.0.0 refused as constraints, which are renamed, inverted and refused as syntax
(ltr8-io/ltr8-internet#80, under What it must change).

What a caller of 1.0.0 loses:

- The ten parsers: `IPv4AddressParser`, `IPv6AddressParser`, `IPv4NetworkParser`,
  `IPv6NetworkParser`, `HostNameParser`, `HostPortParser`, `MailboxParser`, `UriParser`,
  `IriParser` and `UriTemplateParser`, with their `parse`, `try_parse`, `is_valid`, `violation`
  and options.
- The statics that read and wrote: `parse_ipv4`, `parse_ipv6`, `parse_eui48`, `parse_eui64`,
  `parse_host`, `parse_uri` and `parse_iri`, each with its `try_parse_` and `is_` form, and
  `eui48_text`, `eui64_text` and `host_text`.
- The class methods `parse`, `try_parse` and `is_valid` of `HostName`, `HostPort`, `Mailbox` and
  `UriTemplate`.

What it gains:

- Eleven formats, each an immutable object made by its constructor of keywords:
  `Ipv4AddressFormat` and `Ipv6AddressFormat` (`within`, `excluding`), `Ipv4NetworkFormat` and
  `Ipv6NetworkFormat` (`min_prefix`, `max_prefix`, `within`, `excluding`), `EuiFormat` (`width`,
  `'eui48'` or `'eui64'`), `HostNameFormat` (`refuse_idn`), `HostFormat`, `HostPortFormat`
  (`refuse_idn`, `refuse_no_port`, `min_port`, `max_port`), `MailboxFormat`
  (`allow_dot_atom_domain`, `allow_internationalized`, `min_length`, `max_length`), `IriFormat`
  (`grammar`, `'iri'` or `'uri'`, `min_length`, `max_length`, `schemes`, `refuse_relative`,
  `refuse_fragment`) and `UriTemplateFormat` (`min_length`, `max_length`, `max_level`). Each takes
  `read_refusal` and `write_refusal` too, has `STANDARD`, the format of no option, and answers what
  holds in it, the defaults included.
- Each format's reads: `read`, of its type, `read_str`, the text as given, and `read_value`, a
  value of the caller's made from the parts, each with a `try_` beside it and `is_valid`, each of a
  text and of a range of one. An EUI's `read` answers `bytes`, as `parse_eui48` did, and
  `read_int` its `int`.
- Each format's writes: `write`, of its type, `write_str`, the caller's text as given, and of an
  address, a network and an EUI `write_value`, of the parts a value function is handed, and an EUI's
  `write_int`, each answering a `str`, with an `is_writable` of each, true exactly where the write
  would write. A write answers a text that the format reads back, and writes no text the format's
  options refuse.
- Each format's `ReadRefusal` and `WriteRefusal`, the methods a refusal of the caller's has, which
  answer the exception a refused read or write raises. Each is handed the format and why, and a
  read's the very object the read was given and its range. Beside `syntax`, `constraint` and
  `length` are `bound`, of a network's prefix, a port and a template's level, handed the figure and
  its bound, `host_bits`, of a network's host bits, handed its prefix length, and a write's
  `unwritable`, handed the reason alone. A reference's `constraint` is handed the index past its
  scheme. A host and port's `syntax`, of a read and of a write, is handed one more argument, last:
  the host's reason, a `HostReason`, for `HOST` and for `HOST_TOO_LONG` (whose host's reason is
  `NAME_TOO_LONG`), read under the format's own `refuse_idn`, and `None` for every other reason,
  so that a caller's refusal learns why the host was refused without reading the text again.
  `xn--zz:80` is `HOST` at 0, handed `NOT_AN_A_LABEL` where `refuse_idn` is unset and
  `INTERNATIONALIZED_LABEL` where it is set. A caller's refusal whose `syntax` takes the six
  arguments of a read, or the four of a write, and no more, is still taken when the format is
  made, since a refusal is held only to the names of its methods, but raises Python's own
  `TypeError` when a read or a write refuses and calls it with one more positional argument; a
  type checker reports it against the protocol. The library's own `syntax` of a host and port
  makes its cause of the host's reason it is handed, and raises a `ValueError` where that reason
  does not fit the reason, or a `TypeError` where it is neither a `str` nor `None`.
  `DEFAULT_READ_REFUSAL` and `DEFAULT_WRITE_REFUSAL` are the library's own. Each protocol
  names the package as its module, as every public class does: its `repr`, a signature and a type
  checker's message spell it `ltr8.internet.IriFormat.ReadRefusal`, and a pickle finds it there.
- `InternetTextError`, a `ValueError` and no `InternetError`, with a `reason` of its own,
  `InternetTextReason`: what a write raises by default for a value that no text of the form
  spells, an IPv6 address with a zone identifier (`'SCOPED_ADDRESS'`), an EUI of another width than
  the format's (`'EUI_WIDTH'`), and a network's parts whose prefix length is past the family's width
  (`'PREFIX_LENGTH'`); and what `encode_punycode` raises for a text that holds a lone surrogate
  (`'CODE_POINT'`), whose Punycode every read refuses, the hub's writer's reason of that name.
- A read takes octets as well as a `str`: the UTF-8 of a text in `bytes`, a `bytearray` or a
  `memoryview` of bytes, read in place, its index counting octets, in every format but
  `UriTemplateFormat`, and in `parse_ipv4_network`, `parse_ipv6_network` and their `try_parse_`
  and `is_` forms. Each maximal subpart of a sequence that is no UTF-8 (the Unicode Standard,
  section 3.9) is read as a character that no format admits, as a lone surrogate is, refused where
  one would be, at its first octet, and counts one code point in a length. `read_str` of octets
  answers the `str` they are. The type `Octets` names the three. A read of octets is linear in
  them: the range is decoded once, and a refusal's index is found among the octets only where a
  read refuses, never by a quiet read. The suite's 1,541 cases of `octets` are now run, and none is
  skipped.
- A length refusal carries the count of the text beside the bound, by the owner's rule for every
  library: `IriConstraintError`, `MailboxConstraintError` and `UriTemplateConstraintError` have
  `count`, the code points of the text read, or of the text a write would have written, for
  `MIN_LENGTH` and `MAX_LENGTH`, and `None` for every other constraint. Its `args` are below,
  under what a caller must change.
- A constraint error's `bound` is the figure of the option that was broken, an `int`, wherever
  that figure is a whole number, the caller's own or the default, and never the figure read from
  the text (ltr8-io/ltr8-io-standards#118): a network's `MIN_PREFIX` and `MAX_PREFIX` answer the
  format's `min_prefix` and `max_prefix`, a host and port's `MIN_PORT` and `MAX_PORT` its
  `min_port` and `max_port`, and a template's `MAX_LEVEL` its `max_level`, where each answered
  `None`, or had no `bound`. A length's `bound` is as it was, with its `count`. `WITHIN`,
  `EXCLUDING`, `SCHEMES` and `ZERO_HOST_BITS`, of no such figure, answer `None`. The caller's
  `bound` is handed what it was: the figure found and the bound. No message changes: none holds a
  figure read from the text. Its `args` are below, under what a caller must change.

What it must change:

- Breaking: the four boolean options that were on where unset, and refused as a constraint named
  for the option, are gone, with their constraints, and no alias of them is kept
  (ltr8-io/ltr8-internet#80). In their place are four options that are off where unset, as every
  boolean option of the family is, and narrow the grammar: each refuses for a reason of the read,
  as a `...SyntaxError` with an index, in its place in the read's order (the hub's
  `conformance/cases/README.md`, The reasons):

  | 1.0.0 | Now | Refused for, at |
  |---|---|---|
  | `allow_idn=False` of a host name and a host and port, the constraint `ALLOW_IDN` | `refuse_idn=True` | a label that begins `xn--` in any case, or holds a character beyond ASCII, a lone surrogate and a maximal subpart of octets among them: `INTERNATIONALIZED_LABEL` at the label's start, judged first of the label's checks but its size, and of a host and port `HOST` at that index, whose `__cause__` is the name's `INTERNATIONALIZED_LABEL` |
  | `allow_no_port=False` of a host and port, the constraint `ALLOW_NO_PORT` | `refuse_no_port=True` | no `:` after the host, or nothing after it: `MISSING_PORT` at the text's length, after the host's own refusal and before the port's characters |
  | `allow_relative=False` of a reference, the constraint `ALLOW_RELATIVE` | `refuse_relative=True` | no scheme: `MISSING_SCHEME` at 0, before every component, and under the `'uri'` grammar after `NON_ASCII` |
  | `allow_fragment=False` of a reference, the constraint `ALLOW_FRAGMENT` | `refuse_fragment=True` | a `#`: `FRAGMENT` at the first `#`, after every fault before it and before the fragment's characters |

  A caller who set an option to `False` sets the new one to `True`; one who left it unset, or set
  it `True`, leaves the new one unset. A refusal that was a `HostNameConstraintError`, a
  `HostPortConstraintError` or an `IriConstraintError` of the four constraints is a
  `HostSyntaxError`, a `HostPortSyntaxError` or an `IriSyntaxError`, each a `ValueError` and an
  `InternetError` still, of `reason` and `index`, where code that matched `error.constraint`
  matches `error.reason`. The reasons `INTERNATIONALIZED_LABEL`, `MISSING_PORT`, `MISSING_SCHEME`
  and `FRAGMENT` are added to `HostReason`, `HostPortReason` and `IriReason`, and the constraints
  `ALLOW_IDN`, `ALLOW_NO_PORT`, `ALLOW_RELATIVE` and `ALLOW_FRAGMENT` leave `Constraint`.
- Breaking: `HostNameConstraintError` is gone, since a host name has no constraint left, and a
  `HostParserError` is a `HostSyntaxError` alone. A host name format's `ReadRefusal` and
  `WriteRefusal` have `syntax` alone, and a host and port format's `syntax` and `bound`: neither
  asks a caller's refusal for `constraint`, and a refusal that has one is still taken.
- A host name's and a host and port's `write` of a value refused under the new options are refused
  as the read of the text the write would have made: the same reason, the same index into that
  text, and the same message, and a host's refusal as the cause at its own index. The write
  refusal is handed that text and that index. `write_str` of the caller's text is refused at the
  index its read gives.
- A format made without the four answers every text and every value as before.
- Each removed call becomes a call on a format, and the README's table gives the one for each.
- `violation(value)` becomes `is_writable(value)`, which answers whether in place of the option
  broken; `write(value)` raises the refusal that names it. A network format's `write` and
  `is_writable` of an `IPv4Interface` or `IPv6Interface`, which `violation` judged, answering
  `ZERO_HOST_BITS` where it held host bits and raising a `ValueError` for a zone, raise a
  `TypeError`: a format writes a network, and `network_text` an interface.
- A write of an EUI of another width, a `ValueError` of `eui48_text`, is an `InternetTextError` of
  `EUI_WIDTH`, and a write of an address with a zone identifier, a `ValueError` of `address_text`,
  is one of `SCOPED_ADDRESS`. `encode_punycode` of a text of 256 code points or fewer that holds
  a lone surrogate, a plain `ValueError` in 1.0.0, raises an `InternetTextError` of `CODE_POINT`,
  in the same order, before any of the text is encoded. Each is a `ValueError` still.
- A read of octets, a `TypeError` in 1.0.0, is read. A `memoryview` of items wider than a byte
  is still a `TypeError`, and so is octets given to a template's read, to `decode_punycode` and to
  a write of a text.
- Breaking: an EUI's `write` and `is_writable` take a `memoryview` as a read takes it. A view of
  items wider than a byte, which 1.0.0's `eui48_text` and `eui64_text` wrote as the bytes of its
  memory, in the host's byte order, and a view of no one run, which they wrote as its items, are
  each a `TypeError`. Code that wrote such a view writes `bytes` of the octets meant, in the order
  meant. A view of one-octet items, of any format or number of dimensions, is written as its
  octets, as before.
- Breaking: `encode_punycode` of a text that holds a lone surrogate raised a plain `ValueError` in
  1.0.0, of `args` `('the text holds a lone surrogate',)`, and raises an `InternetTextError`, of
  `args` `('the text holds a lone surrogate', 'CODE_POINT')`. Code that catches `ValueError` is
  unchanged. Code that unpacks one, `(message,) = error.args`, reads `error.args[0]`, and code
  that matches the `args` whole, or `type(error) is ValueError`, matches the new `args` or
  `error.reason == 'CODE_POINT'`, or catches `InternetTextError`.
- Breaking: `IriConstraintError`, `MailboxConstraintError` and `UriTemplateConstraintError` have
  four `args`, `(message, constraint, bound, count)`, in place of 1.0.0's three, `(message,
  constraint, bound)`. Code that unpacks three, `message, constraint, bound = error.args`, unpacks
  four, or reads `error.constraint`, `error.bound` and `error.count`.
- Breaking: `AddressConstraintError`, `NetworkConstraintError` and `HostPortConstraintError` gain
  `bound`, and have three `args`, `(message, constraint, bound)`, in place of 1.0.0's two,
  `(message, constraint)` (ltr8-io/ltr8-io-standards#118). Code that unpacks two, `message,
  constraint = error.args`, unpacks three, or reads `error.constraint` and `error.bound`. A
  `UriTemplateConstraintError` of `MAX_LEVEL` has the format's `max_level` as its `bound`, and
  its third of `args`, where it had `None`: code that told a length by `error.bound is not None`
  tells it by `error.constraint`.
- A caller's object is told by its own type, and never by its `__class__`: one that claims a `str`,
  octets, an `int`, an `ipaddress` value or a value of the library's, and is none, is a
  `TypeError` from every read, write, option and function, and is unequal to every value and
  format. A subclass of `bytes` or `bytearray` is read through the built-in type's buffer, and its
  own `__buffer__` is never asked, where 1.0.0's `eui48_text` and `eui64_text` asked it. A
  released `memoryview` is the host's `ValueError` from every read, quiet read, check and write.
- A write of an address or a network, `address_text`, `network_text` and `HostPort` read the bits
  and the prefix length that the host's value holds as plain `int`s, and ask no method of a
  caller's subclass of `int` that the value was made of. Bits outside the family's range are a
  `ValueError`, as in 1.0.0. A value that holds no bits, no prefix length, no address or no
  network, as one made by `object.__new__`, is a `TypeError`, where 1.0.0 raised the host's
  `AttributeError`.
- A write of an address or a network, `address_text`, `network_text`, `HostPort` and a network
  given to `within` or `excluding` write and judge an `ipaddress` value by what it holds: its bits
  and zone are read from the host's slots, and a network's or an interface's fields from its
  instance dict. 1.0.0 read them through the value's attributes and the host's properties, so a
  caller's subclass whose `__getattribute__`, properties or methods answered otherwise was written
  as it answered. An honest value is written as in 1.0.0.
- A `HostPort` compares and hashes an address by its family and its bits, and asks nothing of a
  caller's subclass, as 1.0.0's asked its `__eq__` and `__hash__`. Its `repr` shows an address as
  its family's type of the library's text, `IPv4Address('1.2.3.4')`, where 1.0.0 showed the
  address's own `repr`: an IPv4-mapped IPv6 address is shown in its dotted form on every Python.
- Breaking: a network's prefix length outside 0 to the family's width, which 1.0.0's
  `network_text` wrote, as `10.0.0.0/33` or `10.0.0.0/-1`, is a `ValueError`. Only a value set
  past its constructor holds one: no `IPv4Network` or `IPv6Network` the host makes does.
- `HostPort` judges an address when it is made, as its text is written: bits out of range, or no
  bits, are refused then, where 1.0.0 refused an IPv4 address's only when the host and port was
  written. A zone is refused when it is made, as in 1.0.0.
- The `repr` of a value that 1.0.0 showed as its `parse` names the format's read in its place:
  `HostNameFormat.STANDARD.read('a.b')` for `HostName.parse('a.b')`, and the same of a `Mailbox`,
  a `UriTemplate` and the host of a `HostPort`. It evaluates to an equal value wherever 1.0.0's
  did, and code that matched the old text matches the new.

`parse_ipv4_network`, `parse_ipv6_network`, their `try_parse_` and `is_` forms, `network_text` and
`address_text` are kept, since no format's call equals them: they read and write a network's host
bits, which a format refuses. The values, the Punycode and `idna_` functions, the refusals and
their reasons and constraints are unchanged, but for the `repr` above and `encode_punycode`'s
refusal of a lone surrogate. A boolean option of `None`
is unset, as in 1.0.0.

## 1.0.0 - 2026-12-17

The first release. It reads the text forms of network identifiers, each to its standard: IPv4 and
IPv6 addresses and networks, EUI-48 and EUI-64 addresses, host names by IDNA2008 with Punycode,
hosts and hosts with a port, URI and IRI references, URI Templates, which it also expands, and
mailboxes. It passes every case of the hub's conformance suite that a `str` library is asked, and
skips the cases of `octets`.

- **Dependencies.** Two, of the family: `ltr8-unicode-units>=1.0,<2` and
  `ltr8-unicode-identifier>=1.1,<2`, both from PyPI.
- **Values.** An address is `ipaddress.IPv4Address` or `IPv6Address`. A plain read of a network
  answers an `IPv4Interface` or `IPv6Interface`, which keeps the host bits, and a network parser an
  `IPv4Network` or `IPv6Network`, which holds none. An EUI is `bytes`. A host name, a host and port,
  a reference, a template and a mailbox are classes of the library that do not change, and a host
  is the union of a host name and the two addresses.
- **Refusals.** Each format's refusals have a base, a `ValueError`: `AddressParserError`,
  `NetworkParserError`, `HostParserError`, `HostPortParserError`, `IriParserError`,
  `MailboxParserError`, `UriTemplateParserError` and `PunycodeError`, each the base of that
  format's syntax error and its constraint or limit error, and of no other. An EUI's
  `EuiSyntaxError` has no base of its own, and the refusal of an expansion is none of them. A later
  minor version may add a kind, so a caller that matches every kind keeps a default arm.
- **What a refusal holds.** A refusal gives its reason, its index in code points and the option
  broken, and nothing of the text: no message, attribute or cause holds a character of it. A
  host and port's refusal of reason `HOST` holds the host's refusal as its `__cause__`.
- **Lengths.** A URI or IRI reference and a URI Template are read to 8,192 code points, and a
  mailbox of dot atoms to 1,024, unless a parser sets `max_length`, to 65,536 and 8,192 at most. A
  lone surrogate counts one. A length refused is an `IriConstraintError`, a
  `MailboxConstraintError` or a `UriTemplateConstraintError` whose `bound` is the `int` the text was
  held to, and `None` for every other constraint. The message says code points: `the text is longer
  than max_length, 8192 code points`. A label's 63, a name's 253 and a local part's 64 count octets,
  as their standards state them.
- **Punycode.** Punycode past 256 code points, read or written, is a limit that no option moves:
  `decode_punycode` and `encode_punycode` raise a `PunycodeLimitError` whose `limit` is `TOO_LONG`,
  of the type `PunycodeLimit`, whose `bound` is 256, and whose `index` is `None` for a text
  written.
- **Unicode.** A host name beyond ASCII is judged by the host's version of Unicode, 15.0 in Python
  3.12 to 17.0 in Python 3.15.
