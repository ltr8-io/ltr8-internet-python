# Changelog

What each version of `ltr8-internet` changed. The versions are the project's, the same in every
port.

## Unreleased

- The first implementation: addresses, networks and EUIs; host names, hosts and hosts with a port,
  by IDNA2008, with Punycode; URI and IRI references; URI Templates, read and expanded; and
  mailboxes. It passes every case of the hub's conformance suite that a `str` library is asked,
  and skips the cases of `octets`.
- The one dependency, `ltr8-unicode-identifier`, is named by a reference to a commit of its
  repository, since it is not released. The reference is replaced by a version before this library
  is released, which PyPI would otherwise refuse.
