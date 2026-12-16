# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## Unreleased

The first release. It reads the text forms of network identifiers, each to its standard: IPv4 and
IPv6 addresses and networks, EUI-48 and EUI-64 addresses, host names by IDNA2008 with Punycode, hosts
and hosts with a port, URI and IRI references, URI Templates, which it also expands, and mailboxes.
It passes every case of the hub's conformance suite that a `str` library is asked, and skips the
cases of `octets`.

- **Dependencies.** Two, of the family: `ltr8-unicode-units>=1.0,<2` and
  `ltr8-unicode-identifier`. The second is named by a reference to a commit of its repository until
  that library is released, and by a version before this one is.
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
