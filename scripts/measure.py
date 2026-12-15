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
TIME_BUDGET_US = {"name": 15.0, "other": 2.0}
MEMORY_BUDGET = 40.0


def shapes(n: int) -> dict[str, tuple[str, Callable[[str], object], str]]:
    """The texts to try, by name: the text, the read, and the kind of budget."""
    uri = lib.UriParser(max_length=65536).parse
    iri = lib.IriParser(max_length=65536).parse
    template = lib.UriTemplateParser(max_length=65536).parse
    dot_atom = lib.MailboxParser(allow_dot_atom_domain=True, max_length=8192).parse
    pairs = max(n // 2, 1)
    return {
        "name: u.u.u": ("\u00fc." * pairs + "\u00fc", lib.HostName.parse, "name"),
        "name: a.a.a": ("a." * pairs + "a", lib.HostName.parse, "name"),
        "name: 63-char labels": (("a" * 63 + ".") * (n // 64) + "a", lib.HostName.parse, "name"),
        "name: right to left": ("\u0627." * pairs + "\u0627", lib.HostName.parse, "name"),
        "name: xn-- labels": ("xn--bcher-kva." * (n // 14) + "a", lib.HostName.parse, "name"),
        "name: ZWJ labels": (
            "\u0915\u094d\u200d\u0937." * (n // 4) + "a",
            lib.HostName.parse,
            "name",
        ),
        "name: 58-char U-labels": (
            ("\u00fc" * 58 + ".") * (n // 59) + "a",
            lib.HostName.parse,
            "name",
        ),
        "name: late fault": ("a." * pairs + "-", lib.HostName.parse, "name"),
        "host: bracket": ("[" + "1:" * pairs, lib.parse_host, "other"),
        "ipv6: long": (":".join(["1"] * 8) + "x" * n, lib.parse_ipv6, "other"),
        "network: long prefix": ("1.2.3.4/" + "1" * n, lib.parse_ipv4_network, "other"),
        "host-port: name": ("\u00fc." * pairs + ":80", lib.HostPort.parse, "name"),
        "uri: path": ("s:" + "a/" * min(pairs, 32000), uri, "other"),
        "uri: percent": ("s:" + "%41" * min(n // 3, 21000), uri, "other"),
        "iri: ucschar": ("s:/" + "\u00fc" * min(n, 32000), iri, "other"),
        "uri: userinfo": ("//" + "u:" * min(pairs, 32000) + "@h", uri, "other"),
        "template: expressions": ("{a}" * min(n // 3, 21000), template, "other"),
        "template: names": (
            "{" + ",".join(f"a{i}" for i in range(min(n // 8, 5000))) + "}",
            template,
            "other",
        ),
        "template: modifiers": ("{a:9999,b*}" * min(n // 11, 5000), template, "other"),
        "mailbox: dot atoms": ("a." * 2000 + "a@" + "b." * 2000 + "b", dot_atom, "other"),
        "mailbox: local part": ("a." * pairs + "@x.com", lib.Mailbox.parse, "other"),
        "mailbox: domain": (
            "a@" + "\u00fc." * pairs,
            lib.MailboxParser(allow_internationalized=True).parse,
            "name",
        ),
        "punycode: long": ("a" * n, lib.decode_punycode, "other"),
        "eui: long": ("0" * n, lib.parse_eui48, "other"),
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
