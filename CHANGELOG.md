# Changelog

What each version of `ltr8-internet` changed. Its `MAJOR.MINOR` is the project's, the same in every
port; its patch is this port's own.

## Unreleased

- The first implementation: addresses, networks and EUIs; host names, hosts and hosts with a port,
  by IDNA2008, with Punycode; URI and IRI references; URI Templates, read and expanded; and
  mailboxes. It passes every case of the hub's conformance suite that a `str` library is asked,
  and skips the cases of `octets`.
- The dependencies are of the family: `ltr8-unicode-units>=1.0,<2`, from PyPI, and
  `ltr8-unicode-identifier`, which is named by a reference to a commit of its repository, since it
  is not released. The reference is replaced by a version before this library is released, which
  PyPI would otherwise refuse.
- A length limit counts code points, where it counted octets of UTF-8: the `min_length` and
  `max_length` of a URI or IRI reference, a URI Template and a mailbox of dot atoms, and
  Punycode's 256. The defaults and upper bounds are the same figures. A reference of 8,192
  characters beyond ASCII is read, where 8,192 octets refused it. A lone surrogate counts one. A
  label's 63, a name's 253 and a local part's 64 stay octets, as RFC 1035 and RFC 5321 state them,
  and the local part's 64 are counted by `ltr8-unicode-units`.
- The message of a refused length states the limit and says code points: `the text is longer than
  max_length, 8192 code points`, `the text is shorter than min_length, 4 code points`, and
  `the Punycode is longer than 256 code points`. No attribute holds the limit.
- A refusal holds nothing of the text, as before, and a test holds it for every path that refuses.
  An internal error no longer names a code point by `U+XXXX`.
