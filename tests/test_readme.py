"""The README is true: its examples run, and every name and figure it states is the library's."""

import ast
import re
from pathlib import Path

import ltr8.internet as library
from tests.hub.suite import ABSENT, open_hub
from tests.hub_adapter import ADAPTER

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")

# The public names of 1.0.0 that the formats, and their syntax refusals, took the place of.
REMOVED = [
    "HostNameConstraintError",
    "HostNameParser",
    "HostPortParser",
    "IPv4AddressParser",
    "IPv4NetworkParser",
    "IPv6AddressParser",
    "IPv6NetworkParser",
    "IriParser",
    "MailboxParser",
    "UriParser",
    "UriTemplateParser",
    "eui48_text",
    "eui64_text",
    "host_text",
    "is_eui48",
    "is_eui64",
    "is_host",
    "is_ipv4",
    "is_ipv6",
    "is_iri",
    "is_uri",
    "parse_eui48",
    "parse_eui64",
    "parse_host",
    "parse_ipv4",
    "parse_ipv6",
    "parse_iri",
    "parse_uri",
    "try_parse_eui48",
    "try_parse_eui64",
    "try_parse_host",
    "try_parse_ipv4",
    "try_parse_ipv6",
    "try_parse_iri",
    "try_parse_uri",
]


class _Counted(ast.NodeTransformer):
    """Turns each ``assert`` into a call that counts it, so that an assert never reached is seen."""

    def __init__(self) -> None:
        self.written = 0

    def visit_Assert(self, node: ast.Assert) -> ast.AST:
        self.written += 1
        call = ast.Call(ast.Name("checked", ast.Load()), [node.test], [])
        return ast.copy_location(ast.Expr(call), node)


def test_the_examples_run_and_every_check_in_them_is_reached() -> None:
    blocks = re.findall(r"```python\n(.*?)```", README, re.DOTALL)
    assert len(blocks) == 4
    for block in blocks:
        tree = _Counted()
        module = ast.fix_missing_locations(tree.visit(ast.parse(block)))
        reached: list[bool] = []

        def checked(held: object, reached: list[bool] = reached) -> None:
            reached.append(bool(held))

        exec(compile(module, "README.md", "exec"), {"checked": checked})
        assert tree.written > 0
        assert reached == [True] * tree.written


def test_every_public_name_is_in_the_surface_table_and_no_other_is() -> None:
    table = README[README.index("## The public surface") : README.index("## Rules a newcomer")]
    mentioned = set(re.findall(r"`([A-Za-z_][A-Za-z0-9_]*)`", table))
    missing = [
        name
        for name in library.__all__
        if name not in mentioned
        and not name.endswith(("SyntaxError", "ConstraintError"))
        and not name.startswith(("try_parse_", "is_"))
    ]
    assert missing == []
    assert "`...SyntaxError`" in table


def test_every_removed_name_is_in_the_table_of_what_replaces_it() -> None:
    table = README[README.index("## What the formats replace") : README.index("## Rules a")]
    for name in REMOVED:
        assert f"`{name}" in table, name
        assert not hasattr(library, name), name


def test_the_conformance_figures_are_the_suites() -> None:
    # The prose as one line, which is wrapped.
    section = " ".join(README[README.index("## Conformance") : README.index("## Unicode")].split())
    assert f"{ADAPTER.counts.run:,} cases of 41 files, written to version 3" in section
    assert "The port lacks no capability, and runs every case: the 1,543 of octets" in section
    assert "the 123 of a lone surrogate" in section
    assert "the 25 that name a network of the other family" in section
    assert "the 20 of a prefix of a list or a map" in section
    assert "the 15 of an option below 0" in section
    assert "the 1,232 that write a value, 358 of them under options and 238 refused" in section
    assert "the 167 that state a count among them" in section
    # The port declares nothing, so the reader skips nothing.
    assert not ADAPTER.declared
    assert not ADAPTER.counts.skipped
    # Each figure is the hub's, at the pin: its table of the capabilities, and its cases.
    hub = open_hub(ADAPTER)
    table = (hub.root / "conformance" / "cases" / "README.md").read_text(encoding="utf-8")
    for name, figure in (
        ("octets", "1,543"),
        ("lone_surrogates", "123"),
        ("other_family_network", "25"),
        ("PREFIX_OF_COMPOSITE", "20"),
        ("write_options", "358"),
        ("write_reasons", "238"),
        ("count", "167"),
    ):
        assert f"| `{name}` | {figure} |" in table, name
    assert sum(1 for case in hub.cases if case.value is not ABSENT) == 1_232
    assert len(hub.families) == 41


def test_the_limits_are_the_libraries() -> None:
    table = README[README.index("## The limits") : README.index("## What a read costs")]
    assert "| URI reference, IRI reference | 8,192 code points | 65,536 |" in table
    assert "| URI Template | 8,192 code points | 65,536 |" in table
    assert "| Mailbox with `allow_dot_atom_domain` | 1,024 code points | 8,192 |" in table
    assert library.IriFormat(grammar="uri").max_length == 8192
    assert library.IriFormat(max_length=65536).max_length == 65536
    assert library.UriTemplateFormat().max_length == 8192
    assert library.MailboxFormat(allow_dot_atom_domain=True).max_length == 1024
    assert library.MailboxFormat(allow_dot_atom_domain=True, max_length=8192).max_length == 8192


def test_the_python_and_unicode_table_is_what_the_hosts_have() -> None:
    section = README[README.index("## Unicode") : README.index("## Building")]
    rows = dict(re.findall(r"\| (3\.\d+) \| ([0-9.]+) \|", section))
    assert rows == {"3.12": "15.0", "3.13": "15.1", "3.14": "16.0", "3.15": "17.0"}
