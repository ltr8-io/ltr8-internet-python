"""
Looks for the dearest input of each read, and says what it costs: time per character, and peak
memory as a multiple of the text. Every shape below is tried at two sizes; a read whose time per
character grows with the size is not linear, and fails here. Nothing it tries may be dearer than
its budget. The tests read no clock: run this by hand, and again when a read changes.

    python scripts/measure.py            # time and memory
    python scripts/measure.py --quick    # one size, for a look
"""

import argparse
import contextlib
import sys
import time
import tracemalloc
from collections.abc import Callable

import ltr8.internet as lib

# Budgets: microseconds per character of the text, and peak memory as a multiple of the text's own
# size in octets. The host name's is the dearest: each character of a label that is not ASCII is
# judged by the Unicode data of the host, and no limit of the library bounds a name's text.
# Octets that hold subparts are decoded once, by the host, and their budget is a tenth of a
# microsecond an octet at most, with five times as much for a slow machine: a read that decoded a
# subpart at a time took from 0.7 to 3.6.
TIME_BUDGET_US = {"name": 15.0, "other": 2.0, "octets": 0.5}
# A template keeps each distinct name as a str of its own, about 130 octets for two or three
# characters of the text, so its dearest text is a list of distinct two-character names: 42.5 times.
MEMORY_BUDGET = 48.0


_NAME_CHARACTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"


def _names(count: int, width: int) -> str:
    """A template of ``count`` distinct variable names of ``width`` characters each."""
    base = len(_NAME_CHARACTERS)
    found = []
    for counted in range(count):
        number = counted
        digits = []
        for _ in range(width):
            number, rest = divmod(number, base)
            digits.append(_NAME_CHARACTERS[rest])
        found.append("".join(reversed(digits)))
    return "{" + ",".join(found) + "}"


def _encoded_names(count: int) -> str:
    found = [f"%{number // 16:X}{number % 16:X}" for number in range(count)]
    return "{" + ",".join(f"%41{name}" for name in found) + "}"


def shapes(n: int) -> dict[str, tuple[str, Callable[[str], object], str]]:
    """The texts to try, by name: the text, the read, and the kind of budget."""
    uri = lib.IriFormat(grammar="uri", max_length=65536).read
    iri = lib.IriFormat(max_length=65536).read
    template = lib.UriTemplateFormat(max_length=65536).read
    dot_atom = lib.MailboxFormat(allow_dot_atom_domain=True, max_length=8192).read
    pairs = max(n // 2, 1)
    name_read = lib.HostNameFormat.STANDARD.read
    return {
        "name: u.u.u": ("\u00fc." * pairs + "\u00fc", name_read, "name"),
        "name: a.a.a": ("a." * pairs + "a", name_read, "name"),
        "name: 63-char labels": (("a" * 63 + ".") * (n // 64) + "a", name_read, "name"),
        "name: right to left": ("\u0627." * pairs + "\u0627", name_read, "name"),
        "name: xn-- labels": ("xn--bcher-kva." * (n // 14) + "a", name_read, "name"),
        "name: ZWJ labels": (
            "\u0915\u094d\u200d\u0937." * (n // 4) + "a",
            lib.HostNameFormat.STANDARD.read,
            "name",
        ),
        "name: 58-char U-labels": (
            ("\u00fc" * 58 + ".") * (n // 59) + "a",
            lib.HostNameFormat.STANDARD.read,
            "name",
        ),
        "name: A.7 labels": (
            ("\u30fb" * 55 + "\u30a2.") * (n // 57) + "a",
            lib.HostNameFormat.STANDARD.read,
            "name",
        ),
        "name: A.8 labels": (
            ("\u0628" + "\u0660" * 55 + ".") * (n // 57) + "a",
            lib.HostNameFormat.STANDARD.read,
            "name",
        ),
        "idna: A.7 one label": ("\u30fb" * n + "\u30a2", lib.idna_character_violation, "name"),
        "idna: transparents around ZWNJ": (
            ("\u0628" + "\u064b" * 50 + "\u200c" + "\u064b" * 50) * (n // 101) + "\u0628",
            lib.idna_character_violation,
            "name",
        ),
        "idna: A.8 one label": (
            "\u0628" + "\u0660" * n + "\u06f0",
            lib.idna_character_violation,
            "name",
        ),
        "name: late fault": ("a." * pairs + "-", name_read, "name"),
        "host: bracket": ("[" + "1:" * pairs, lib.HostFormat.STANDARD.read, "other"),
        "ipv6: long": (":".join(["1"] * 8) + "x" * n, lib.Ipv6AddressFormat.STANDARD.read, "other"),
        "network: long prefix": ("1.2.3.4/" + "1" * n, lib.parse_ipv4_network, "other"),
        "host-port: name": ("\u00fc." * pairs + "a:80", lib.HostPortFormat.STANDARD.read, "name"),
        "uri: path": ("s:" + "a/" * min(pairs, 32000), uri, "other"),
        "uri: percent": ("s:" + "%41" * min(n // 3, 21000), uri, "other"),
        "iri: ucschar": ("s:/" + "\u00fc" * min(n, 32000), iri, "other"),
        "uri: userinfo": ("//" + "u:" * min(pairs, 32000) + "@h", uri, "other"),
        "template: expressions": ("{a}" * min(n // 3, 21000), template, "other"),
        "template: names of 1 to 3": (
            "{" + _names(min(n // 5, 4000), 3)[1:],
            template,
            "other",
        ),
        "template: 2-char names 1366": (_names(1366, 2), template, "other"),
        "template: 2-char names 2731": (_names(2731, 2), template, "other"),
        "template: 2-char names 5462": (_names(5462, 2), template, "other"),
        "template: 1-char names": (_names(64, 1), template, "other"),
        "template: 3-char names": (_names(min(n // 4, 16000), 3), template, "other"),
        "template: encoded names": (_encoded_names(256), template, "other"),
        "template: modifiers": ("{a:9999,b*}" * min(n // 11, 5000), template, "other"),
        "mailbox: dot atoms": ("a." * 2000 + "a@" + "b." * 2000 + "b", dot_atom, "other"),
        "mailbox: local part": ("a." * pairs + "@x.com", lib.MailboxFormat.STANDARD.read, "other"),
        "mailbox: domain": (
            "a@" + "\u00fc." * pairs + "a",
            lib.MailboxFormat(allow_internationalized=True).read,
            "name",
        ),
        "octets: name u.u.u": (
            "\u00fc." * pairs + "\u00fc",
            lambda text: name_read(text.encode()),
            "name",
        ),
        "octets: iri of subparts": (
            "s:/" + "\u00ff" * min(n, 32000),
            lambda text: iri(text.encode("latin-1")),
            "other",
        ),
        "octets: iri ucschar": (
            "s:/" + "\u00fc" * min(n, 32000),
            lambda t: iri(t.encode()),
            "other",
        ),
        # The octets that cost a read of octets most, five times the size of the rest: their own
        # U+FFFD beside subparts, which a read that cannot tell the two apart decodes a subpart at
        # a time, and runs of subparts before a fault at the end, whose index a refusal finds.
        "octets: name, U+FFFD, subparts": (
            "\xef\xbf\xbd" + "\xff" * (5 * n - 3),
            lambda text: name_read(text.encode("latin-1")),
            "octets",
        ),
        "octets: eui, alternating": (
            "\xef\xbf\xbd\xff" * (5 * n // 4),
            lambda text: lib.EuiFormat.STANDARD.read(text.encode("latin-1")),
            "octets",
        ),
        "octets: network, late fault": (
            "\xed\xa0\x80" * (5 * n // 3),
            lambda text: lib.parse_ipv4_network(text.encode("latin-1")),
            "octets",
        ),
        "octets: host-port, bracket": (
            "[" + "\xff\xef\xbf\xbd" * (5 * n // 4),
            lambda text: lib.HostPortFormat.STANDARD.read(text.encode("latin-1")),
            "octets",
        ),
        "punycode: long": ("a" * n, lib.decode_punycode, "other"),
        "eui: long": ("0" * n, lib.EuiFormat.STANDARD.read, "other"),
    }


def cost(read: Callable[[str], object], text: str, repeat: int) -> tuple[float, float]:
    """Seconds per character, best of ``repeat``, and peak memory as a multiple of the text."""
    best = float("inf")
    for _ in range(repeat):
        started = time.perf_counter()
        with contextlib.suppress(ValueError):
            read(text)
        best = min(best, time.perf_counter() - started)
    tracemalloc.start()
    try:
        with contextlib.suppress(ValueError):
            read(text)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    return best / max(len(text), 1), peak / max(len(text.encode("utf-8", "surrogatepass")), 1)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    arguments = parser.parse_args()
    sizes = (20_000,) if arguments.quick else (20_000, 80_000)
    failed = 0
    print(f"{'shape':28} {'chars':>7} {'us/char':>9} {'memory x':>9}")
    for name in shapes(sizes[0]):
        previous = None
        for n in sizes:
            text, read, kind = shapes(n)[name]
            seconds, multiple = cost(read, text, 1 if arguments.quick else 3)
            micro = seconds * 1e6
            verdict = ""
            if micro > TIME_BUDGET_US[kind] or multiple > MEMORY_BUDGET:
                verdict = "  OVER BUDGET"
            if previous is not None and micro > previous * 2.5 + 0.05:
                verdict += "  NOT LINEAR"
            failed += bool(verdict)
            print(f"{name:28} {len(text):>7} {micro:>9.3f} {multiple:>9.1f}{verdict}")
            previous = micro
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
