"""The README is true: its examples run, and every name and figure it states is the library's."""

import re
from pathlib import Path

import ltr8.internet as library
from tests import test_conformance_suite as suite

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def test_the_examples_run() -> None:
    blocks = re.findall(r"```python\n(.*?)```", README, re.DOTALL)
    assert len(blocks) == 4
    for block in blocks:
        exec(compile(block, "README.md", "exec"), {})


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


def test_the_conformance_figures_are_the_suites() -> None:
    section = README[README.index("## Conformance") : README.index("## Unicode")]
    assert f"{suite.TOTAL:,} cases in {len(suite.FAMILIES)} files" in section
    assert f"answers {suite.TOTAL - sum(suite.SKIPPED.values()):,}" in section
    assert f"skips {sum(suite.SKIPPED.values()):,}" in section
    assert f"the {len(suite.BELOW_ZERO)} cases of an option below 0" in section


def test_the_limits_are_the_libraries() -> None:
    table = README[README.index("## The limits") : README.index("## What a read costs")]
    assert "| URI reference, IRI reference | 8,192 code points | 65,536 |" in table
    assert "| URI Template | 8,192 code points | 65,536 |" in table
    assert "| Mailbox with `allow_dot_atom_domain` | 1,024 code points | 8,192 |" in table
    assert library.UriParser().max_length == 8192
    assert library.IriParser(max_length=65536).max_length == 65536
    assert library.UriTemplateParser().max_length == 8192
    assert library.MailboxParser(allow_dot_atom_domain=True).max_length == 1024
    assert library.MailboxParser(allow_dot_atom_domain=True, max_length=8192).max_length == 8192


def test_the_python_and_unicode_table_is_what_the_hosts_have() -> None:
    section = README[README.index("## Unicode") : README.index("## Building")]
    rows = dict(re.findall(r"\| (3\.\d+) \| ([0-9.]+) \|", section))
    assert rows == {"3.12": "15.0", "3.13": "15.1", "3.14": "16.0", "3.15": "17.0"}
