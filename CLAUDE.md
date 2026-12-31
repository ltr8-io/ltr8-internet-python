# ltr8-internet — network identifiers of RFC 3986, 3987, 4291, 4632, 5322, 5890 to 5894 and 6570

A Python library, `ltr8.internet`. Its two dependencies are of the family: `ltr8-unicode-units`,
named by its version (`>=1.0,<2`), and `ltr8-unicode-identifier` (`>=1.1,<2`), both from PyPI.
Every module but `__init__.py` is private:

| File | What it holds |
|---|---|
| `_octets.py` | A text given as octets: the view of them, their range, and the text they read as, decoded once, each maximal subpart of a sequence that is no UTF-8 one lone surrogate; and the octet index of a code point of it, which a refusal alone asks |
| `_text.py` | The range that `pos` and `endpos` give, the length of it in code points asked as "more than" and "fewer than" of `ltr8-unicode-units`, and the one copy of it; the raising of a refusal, outside any `except` |
| `_errors.py` | The refusals, the reasons and constraints as `Literal` types, and the messages, which hold numbers alone |
| `_frozen.py` | What every format and value shares: immutability, no subclass, the validation of options, and `real`, which tells a caller's object by its own type |
| `_format.py` | What every format shares: its reads and writes over a scan and a judgement, the faults a scan answers, the library's two refusals, equality, `repr` and pickle |
| `_formats_address.py`, `_formats_host.py`, `_formats_text.py` | The eleven formats: of an address, a network and an EUI; of a host name, a host and a host and port; of a mailbox, a reference and a template |
| `_scan_address.py` | The scans of an IPv4 or IPv6 address, a network and an EUI |
| `_address.py` | The reads and writers of a network with its host bits, `address_text`, and the lists of networks a format holds |
| `_punycode.py`, `_idna.py` | RFC 3492; RFC 5892's derived property, Appendix A's contexts, and RFC 5893's Bidi rule |
| `_scan_name.py` | A host name, label by label, and a host |
| `_name.py` | `HostName`, the host of a scan, the Punycode functions and the `idna_` functions |
| `_scan_reference.py`, `_ranges.py`, `_reference.py` | The scan of a URI or IRI reference, `ucschar` and `iprivate`, `Iri` |
| `_scan_mailbox.py`, `_mailbox.py` | The scans of a mailbox and of a host and port, `Mailbox` |
| `_scan_template.py`, `_template.py` | The scan of a URI Template, `UriTemplate` and its expansion |
| `_hostport.py` | `HostPort` |

**The values are the host's where the host has one.** An address is an `ipaddress.IPv4Address` or
`IPv6Address`, built from the octets of the library's own scan: the host reads a text loosely
(`tests/test_library.py::test_where_ipaddress_takes_what_the_standard_refuses`). A network that
holds host bits is an `IPv4Interface` or `IPv6Interface`, since no `IPv4Network` holds
`10.0.0.1/8`; a network format, which asks for none, answers a `IPv4Network` or `IPv6Network`. A
host name, a reference, a mailbox, a template and a host with a port are the library's own. A
read takes a `str` or its UTF-8 as octets, but a template's, which takes a `str` alone. The port
judges a character against ASCII's, and never by `\d`, `str.isdigit`, `int` or `$`.

`README.md` is the account a consumer reads. Outstanding work is the hub's issues, and this
repository keeps no list of its own.

This repository is the Python port of the ltr8-internet project, one library in several languages,
managed from its hub, `../ltr8-internet`
([ltr8-io/ltr8-internet](https://github.com/ltr8-io/ltr8-internet)), whose `CLAUDE.md` describes
the flow across repositories. The hub holds what every port shares:

- the issues, for every port: this repository takes none;
- `conformance/cases/`, the conformance suite, whose `README.md` is the contract of what every port
  answers. The tests here read it at the hub commit `SUITE_PIN` names;
- `docs/surface.md`, each public name in each language;
- `docs/differences.md`, the differences between ports that are deliberate, and the capabilities a
  port lacks. This port lacks none, and no case is skipped;
- `docs/releasing.md`, the rules every release keeps.

Three of the project's rules bear on every change here:

- **No port is the reference.** The RFCs and the hub's contract are. What another port answers
  settles nothing.
- **A change starts from an issue at the hub**, which a commit and a pull request name as
  `Refs ltr8-io/ltr8-internet#N` and never close. Issues are off in this repository, and third
  parties cannot open pull requests here (`CONTRIBUTING.md`).
- **The ports agree on `MAJOR.MINOR`, and the patch is this port's own.** A minor or major
  version is released in every port together, on the owner's word, and this port with nothing to
  change still releases the number. A patch is this port's alone: a fix to a defect against the
  suite, to the cost or to the build, or packaging Python alone needs. It changes no surface and
  no answer the suite asks for, and moves no other port's number. A prerelease is this port's own
  and claims no alignment.

## Provenance

Written from the hub's documents, its conformance suite and the text of the RFCs, and from no other
port's code. After its answers passed the suite they were set beside the Java, TypeScript and Rust
ports' over 93,371 texts of the hub's formats and over 2,223,878 host names. The answers were the
same, but for the code points that the Unicode versions of the hosts assign differently and four
labels to which the Rust port gives another Bidi class. Nothing was reported to the hub from this
port's own reading.

## Build

**This list is the CI job, in order** (`.github/workflows/ci.yml`).

```bash
python -m pip install --upgrade pip  # a dependency group needs pip 25.1 or later
python -m pip install --group dev
python -m pip install -e .          # the two dependencies, which mypy and the tests import
ruff check
ruff format --check
mypy                                 # --strict, over src and tests
scripts/fetch-suite.sh               # the conformance suite, into .suite/, at SUITE_PIN
pytest
python scripts/measure.py --quick    # the dearest texts must be linear and in budget
python -m build
twine check --strict dist/*
scripts/smoke.sh                     # installs the wheel into a fresh environment, imports it
```

CI runs the job on Python 3.12.0, the oldest `pyproject.toml` admits, on `ubuntu-24.04`, and on the
newest released line, 3.15, on `ubuntu-26.04`. The names of the two jobs, `Python 3.12` and
`Python 3.15`, are what `main`'s protection asks for. The whole suite is also run by hand on 3.13
and 3.14, whose Unicode is 15.1 and 16.0. The hub's tools, which the shared tests run to plant
faults in a copy of the cases, need Python 3.13, for Unicode data of 15.1. So the job of 3.12.0,
and the release's of 3.12, set up 3.13 as well, and name it in `LTR8_HUB_TOOLS_PYTHON` for the
tests: the tool alone runs on it, and the library on the job's own. By hand on 3.12, set it to a
Python of 3.13 or later.

- The tests run against `src/`, and the editable install brings the dependency.
- `scripts/fetch-suite.sh` takes the suite from the sibling checkout `../ltr8-internet` where that
  holds the commit, and otherwise from GitHub, with no token. A suite that is not fetched, or is of
  another commit, fails the tests and is never skipped.
- `LTR8_HUB_INTERNET` names another directory of the hub's suite to read the cases of. A git
  checkout of the hub is held by its own commit: its `HEAD` must be `SUITE_PIN`, nothing under its
  `conformance/` may differ from that commit, each file compared with the commit's blob so that no
  index flag or ignore hides a change, and a `PIN` in it is not read. Any other directory is held by
  its `PIN`, as `.suite/` is. To try a change to the suite before the pin moves, commit it in a
  clone of the hub, set `SUITE_PIN` to that commit in the working tree alone, uncommitted, and name
  the clone. With it, the hub's `ltr8cases.py plant` shows that the reader finds a fault: give
  `--out` a directory `conformance/cases` within one that holds a `PIN` of the pin, and name that
  directory.
- `python scripts/measure.py` prints the time and the memory of the dearest texts, which the
  README's What a read costs states. No test holds a clock.

## Shipping a change

Every change reaches `main` through a pull request, prose included.

1. The change serves an issue at the hub, unless it is of prose alone. It is made on a branch from
   an up-to-date `main`.
2. A fix starts from its test, seen to fail without it.
3. The whole of Build passes on Python 3.12 and on 3.15, each in an environment of its own.
4. `README.md` and the Invariants below are true of the branch, and `CHANGELOG.md` has what a user
   sees, under `## Unreleased`.
5. Each commit and the pull request name the issue as `Refs ltr8-io/ltr8-internet#N`, never with a
   closing keyword.
6. A CI result is believed only once its run is matched to the head commit by its SHA
   (`gh run list --commit <sha>`).
7. A pull request of code is read by someone who did not write it. The manager merges it, with a
   merge commit, and deletes its branch.

## Releasing

A version published on PyPI is permanent, and no version is set anywhere until the owner has
agreed it. `pyproject.toml` holds the next development version, `1.0.1.dev0`, and no
`Private :: Do Not Upload` classifier. Both dependencies are named by a version, since PyPI refuses
a package that names a direct reference.

1. Before the first tag, the owner makes the environment `pypi` in this repository, with themselves
   as required reviewer and the tags `v*` alone admitted, and a pending trusted publisher on PyPI:
   owner `ltr8-io`, repository `ltr8-internet-python`, workflow `release.yml`, environment `pypi`.
2. A pull request sets `version`, in PEP 440's spelling, gives the changelog's section its version
   and day. On the owner's word its merge commit is tagged `v<version>`.
3. The tag runs `.github/workflows/release.yml`. It refuses a tag that is not the version or is not
   on `main`, runs the CI job on Python 3.12, and waits at the environment for the owner, whose
   approval publishes.
4. A pull request sets `version` to the next development version.

## Conventions

- Python 3.12, and two runtime dependencies, of the family. The dev tools are the `dev` dependency
  group, each pinned exactly.
- `ltr8` is a namespace package, with no `src/ltr8/__init__.py`.
- **A comment says why, never what.** Present tense, current contract. The public surface is the one
  place a docstring says what.
- A behaviour is pinned by a test that asserts results exactly. A message is compared whole.
- No module holds a mutable value that callers share: a table is a `MappingProxyType` or a tuple,
  and nothing is cached. No `functools.cache`.
- No control character, bidirectional control or lone surrogate in source or tests, nor a character
  beyond ASCII: an escape, written `\U000000e9` and not the character. A lone surrogate is
  `chr(0xD800)`.
- An internal contradiction is an explicit `raise AssertionError(...)`, never an `assert` statement
  in `src/`, which `python -O` strips.
- A refusal is raised where it is made, and never held by a name of the frame that raises it. It is
  raised outside any `except` block, so that no `__context__` holds the text.
- Hints are types and no string; `from __future__ import annotations` is not used. A class that the
  library alone makes raises a `TypeError` on construction and on subclassing.
- 100 columns, prose and code, tables and URLs excepted.
- **No test reads a clock.** A rule that a read looks no further is held by what it looks at, by
  the calls it makes, or by the memory it holds.

## Invariants

Each is easy to break silently; the test that holds it is named, and was seen to fail with the rule
broken.

- **Every case of the suite is asked, and passes**: 9,493 at the pin, of version 3 of the case
  format, every one run and none skipped: the 1,543 of `octets`, the 123 of `lone_surrogates`, the
  25 of `other_family_network`, the 20 of `PREFIX_OF_COMPOSITE`, the 358 of `write_options`, the
  238 of `write_reasons` and the 167 of `count`. The suite's reader is `tests/hub/`, the same bytes
  in every Python port, and `tests/hub_adapter.py` is this port's adapter of it, the one file that
  names the library for it. The count of each file and each capability is asserted, and the
  capabilities, the README's tables, its own sections and the spellings out of bounds are held to
  the adapter's listing both ways (`test_hub_suite.py::test_the_suite_passes`). Each case is asked
  of every read of the format of no option, of the standard format and of one made with the
  reader's caller refusals, in each form of a text and of octets, of every write and every check,
  and each figure of the run is the adapter's exactly, and held to a count of the case files
  (`::test_the_figures_are_counted_from_the_cases`). Thirteen formats are the library's; `cidr4`
  and `cidr6` are asked of `parse_ipv4_network`, `parse_ipv6_network` and their `try_parse_`, `is_`
  and `network_text`, `punycode` of `decode_punycode`, `try_decode_punycode` and
  `encode_punycode`, and `uri-template-expansion` of `UriTemplate.expand`, each through a small
  object of the adapter's that calls the function by its own name and takes no caller's refusal.
  A case is never changed to fit the port. The 15 cases of an option below 0 are run, and each is
  refused. A refusal is compared exactly, its kind, its reason or constraint, its index, its count
  and its bound, of a read and of a write, and holds nothing of the caller's text, its
  surroundings in a range, or its octets.
- **The run's notes list first, under `NOT HELD:`, what the adapter claims and no reader can
  hold**, for an assessor to read against the hub's README. There are 60 such lines at the pin,
  and a sixty-first on a host past Unicode 15.1:
  - ten sections of the README stated as asking a port nothing of their own, each with why: What
    a refusal holds, The formats, A write, The length of a text, The reasons, The options, The
    choices, The Unicode version, Disputed cases and The tools. Each rule they state is asked
    through the cases, the reader's own holds or the README's tables, and no function of the
    library is asked for them beyond the formats' reads and writes, but two rules no case asks,
    which the library's own tests hold, each named in its line: The length of a text's limit of n
    code points answered from at most 4n octets
    (`test_library.py::test_octets_past_four_times_the_bound_are_refused_before_they_are_decoded`),
    and The formats' index of an expansion's refusal, which the hub says no case states
    (`test_library.py::test_expansion_is_of_the_values_the_caller_gives`);
  - `cidr4-network: write` and `cidr6-network: write`, 11 and 9 values declined: a value with host
    bits, which an `IPv4Network` or `IPv6Network` cannot hold, and which `write_value` writes from
    its parts;
  - `mailbox: write`, `uri-reference: write`, `iri-reference: write` and `uri-template: write`, 199,
    349, 389 and 313 values declined: a text that no reading of the format admits, under the widest
    options, of which no `Mailbox`, `Iri` or `UriTemplate` can be made, since each is made by a
    read alone. The value of each is its text, and `write_str` writes every such text;
  - the statement that 15.1 is the newest version of Unicode the hub's README states its answers
    for, from its table of a floor and a ceiling, which the reader does not read; and, on a host of
    a version past it, that the host is past it;
  - of each format but `uri-template-expansion`, that the parts of the input a refusal must not
    hold whatever their length are the adapter's, `_input_parts`: the whole input, since a refusal
    holds nothing of it in every port (What a refusal holds). The reader reads each case again
    with its digits and letters moved, and holds a refusal of the same kind, name and figures to
    the same words, so that a part of one or two characters is held too;
  - of the same sixteen formats, the reads that hold nothing so, whose refusal is another where
    the input is moved, or whose input has no digit or letter, by format with their number;
  - that `uri-template-expansion` names no part: its cases hold no input, and a write's refusal is
    not held so;
  - of `host`, `host-port`, `host-name`, `uri-reference` and `iri-reference`, of `read_value` and
    of `try_read_value`, that the value may be a text (`Handed.value_is_text`): a host name or a
    component may be handed as a text equal to the one read, so no argument of the value function
    is held to be no copy of the text.
- **Each format's refusals are of its own classes**, held by `type(error) is`: the adapter states
  the syntax and constraint classes The formats name for it, a limit's for `punycode`, and an
  `InternetTextError` or a `UriTemplateExpansionError` for a write (`refusal_class`). A refusal
  for a set of networks or of schemes carries no figure but its constraint (`option_figures`).
- **A write of Punycode past 256 code points raises `PunycodeLimitError`**, a limit and not a
  writer's refusal, as the hub's `docs/surface.md` names. The adapter states it as the writer's
  reason `TOO_LONG` given by the limit `TOO_LONG` (`writer_limits`), and the reader holds the write
  to that limit, of the README's figure 256, at no index and with no count.
- **A suite that is not fetched, or is of another commit, fails** and never skips
  (`test_hub_suite.py::test_a_checkout_at_another_commit_or_none_is_a_fault` and
  `::test_the_environment_names_a_checkout_held_to_the_pin`). Each plant the hub's tool makes, and
  each table of the README planted, fails the reader alone by the hold it names
  (`::test_each_plant_of_the_hub_fails_by_its_hold`,
  `::test_each_table_of_the_readme_is_held_both_ways`). So does an answer planted in the library:
  each entry point answered wrong, or left out, fails the first case that asks it
  (`::test_each_entry_planted_wrong_fails`, `::test_each_entry_left_out_fails`).
- **The suite's reader passes over nothing it does not know**: `tests/hub/test_reader.py` runs it
  over a made-up library and hub (`tests/hub/made_up.py`), each of whose plants fails by the hold
  that catches it. The reader knows nothing of networks, so that another port can take it.
- **No test is skipped**: a skip would pass where the suite is not fetched (`tests/conftest.py`,
  `tests/hub/test_reader.py::test_no_test_is_skipped`).
- **The reasons and indexes are the contract's**, an index in code points from the start of the text
  passed, always an `int` but for the four reasons that name no place. A write of a value refused
  for a reason a read gives is refused as the read of the text it would have written, at that
  read's index (`test_hub_suite.py::test_the_suite_passes`; `test_messages.py`,
  `::test_a_write_of_a_value_is_refused_as_the_read_of_its_text`).
- **The four options that narrow a read are syntax**: `refuse_idn`, `refuse_no_port`,
  `refuse_relative` and `refuse_fragment`, false where unset, each refused for a reason at an index
  in its place in the read, and none a constraint (the suite's `choice-host-name`,
  `host-port-options`, `reference-options` and `writing-options`;
  `test_messages.py::test_each_option_that_narrows_a_read_has_its_message_whole`). Under
  `refuse_idn` a host and port's `HOST` has the name's `INTERNATIONALIZED_LABEL` as its cause
  (`test_library.py::test_under_refuse_idn_the_cause_of_host_is_the_names_refusal_under_it`).
- **A host and port's `syntax` is handed the host's reason**, last, of a read and of a write: the
  scan's reason of the host's own refusal, under the format's `refuse_idn`, for `HOST` and
  `HOST_TOO_LONG`, and `None` for every other reason. The library's refusal makes the cause of
  it, reading nothing again, and refuses one that does not fit with a `ValueError`
  (`test_library.py::test_a_host_and_port_refusal_is_handed_the_hosts_reason`,
  `::test_a_reason_not_of_the_host_is_handed_no_hosts_reason`,
  `::test_an_a_label_that_is_none_is_handed_by_the_formats_refuse_idn`,
  `::test_a_write_of_a_value_is_handed_the_hosts_reason_of_its_text`,
  `::test_the_librarys_host_and_port_refusal_takes_only_a_hosts_reason_that_fits`).
- **A message is exactly one stated** for every reason and constraint, and quotes nothing
  (`test_messages.py::test_every_message_is_compared_whole`,
  `::test_every_constraint_message_is_compared_whole` for each of the 11 constraints, and
  `::test_an_expansion_refusal_says_what_the_variable_holds_and_where`). A refusal holds nothing of
  the text: no message, attribute, `__context__` or `repr`
  (`test_library.py::test_a_refusal_holds_nothing_of_the_text_and_nothing_chains`).
- **The default maximum is 8,192 code points for a reference and a template, 1,024 for a mailbox
  of dot atoms, and the upper bound eight times it**, judged before any character is read, a lone
  surrogate counting one, at the limit, one under and one over, for characters of one to four
  octets (`test_library.py::test_a_default_length_is_of_code_points_at_one_under_and_one_over`,
  `::test_a_minimum_and_a_maximum_are_of_code_points_at_one_under_and_one_over`,
  `::test_a_lone_surrogate_and_a_pair_are_one_code_point_each`,
  `::test_a_text_too_long_for_a_bound_is_refused_before_one_character_of_it_is_judged`). A length's
  message states the limit and holds no field.
- **The standards' own limits stay in octets**: a label's 63 and a name's 253 as A-labels, and a
  local part's 64 of UTF-8, which `ltr8-unicode-units` counts. Punycode's 256 is the library's own
  and counts code points
  (`::test_a_local_part_is_of_64_octets_whatever_its_characters_are`,
  `::test_punycode_is_of_256_code_points_at_one_under_and_one_over`). A write of Punycode refuses
  in the hub's order, and a lone surrogate as an `InternetTextError` of `CODE_POINT`
  (`::test_a_punycode_write_refuses_its_length_then_a_lone_surrogate_then_its_punycode`).
- **A label past 63 characters is refused before any character of it is judged**, and a name past
  253 octets keeps no label
  (`::test_a_label_past_63_is_refused_before_any_character_of_it_is_judged`,
  `::test_a_read_holds_at_most_a_few_times_its_text_in_memory`).
- **A read of a range copies the range alone**
  (`::test_a_read_of_a_range_reads_the_range_and_copies_nothing_else`).
- **A zone identifier is refused wherever a value is taken**, in an address, a network and an
  interface (`::test_a_zone_identifier_is_refused_wherever_a_value_is_taken`,
  `::test_a_zone_identifier_is_refused_in_a_network_and_an_interface_wherever_one_is_taken`). An
  interface is no address (`::test_an_interface_is_no_address`).
- **What `ipaddress` reads loosely is stated, and each claim is run**
  (`::test_where_ipaddress_takes_what_the_standard_refuses`,
  `::test_where_ipaddress_refuses_what_the_standard_has`).
- **Resolved options make one format**, equal, hashed alike, and pickled whole
  (`::test_resolved_options_make_one_format`,
  `::test_values_and_formats_pickle_and_compare_by_what_they_hold`). Options that admit nothing
  raise when the format is made (`::test_options_that_make_no_format`).
- **No class is subclassed or made but by a read, and none changes**
  (`::test_no_class_is_subclassed`, `::test_a_value_is_made_by_a_read_alone`,
  `::test_a_value_and_a_format_do_not_change`).
- **A refusal is handed the very text, its range, the format and why, by position, and a write's
  is handed no value**
  (`test_format.py::test_a_read_refusal_is_handed_the_very_text_the_range_the_format_and_why`,
  `::test_a_write_refusal_is_handed_text_and_never_the_value`). Each protocol names what the formats
  hand (`::test_the_protocols_name_what_the_formats_hand_and_the_library_holds_them`).
- **A quiet read and the checks call no refusal and make no exception**, caught or not, in any
  frame, `ltr8-unicode-units`' and `contextlib`'s among them, as `sys.monitoring` sees
  (`::test_a_quiet_read_and_the_checks_call_no_refusal_and_make_no_exception`), and nor do the
  quiet reads of the network statics and of Punycode. A quiet read of octets calls no library,
  and finds no index among the octets. A search in `src/` that can stop early is a loop and no
  generator, which is closed by an exception.
- **A write answers a text that the format reads back, and writes no text it refuses**
  (`::test_a_write_answers_the_text_it_reads_back_and_writes_no_text_it_refuses`). A value function
  that answers None is a `TypeError`
  (`::test_a_value_function_that_answers_none_is_a_type_error`).
- **A `str` subclass is read by `str`'s own methods, and octets are read in place, each maximal
  subpart one code point** (`::test_a_str_subclass_is_read_by_its_own_text`,
  `::test_octets_are_read_in_place_and_their_index_counts_octets`,
  `::test_the_decoder_of_octets_reads_each_maximal_subpart_as_the_unicode_standard_does`,
  `::test_a_bytearray_read_is_released_and_may_be_resized`,
  `::test_a_range_of_octets_past_their_end_is_held_to_it_and_an_index_counts_octets`). No method of
  a `str` subclass is asked by a read, a write or a check, and octets to write are read through
  their buffer (`::test_no_method_of_a_str_subclass_is_asked_by_a_read_a_write_or_a_check`,
  `::test_octets_to_write_are_read_through_their_buffer_alone`).
- **Octets are read in linear time**: the range is decoded once, and a read of 100,000 octets of
  the dearest kinds makes as many calls as one of 1,000, none of them into `ltr8-unicode-units`
  but a length's count (`::test_a_read_of_100_000_octets_makes_as_many_calls_as_one_of_1_000`);
  `scripts/measure.py` times the same octets.
- **A length refusal carries the count beside the bound**, of the text read or written
  (`::test_a_length_refusal_carries_the_count_of_code_points_beside_the_bound`).
- **A constraint error's `bound` is the option's figure, never the one read**: a network's
  `min_prefix` and `max_prefix`, a host and port's `min_port` and `max_port`, a template's
  `max_level` and a length's bound, of a read, a write of a text and a write of a value, and
  `None` for `WITHIN`, `EXCLUDING`, `SCHEMES` and `ZERO_HOST_BITS`; the caller's `bound` is handed
  the figure found beside it
  (`::test_a_constraint_refusal_carries_the_options_figure_as_its_bound_and_never_the_found`,
  `test_messages.py::test_every_constraint_message_is_compared_whole`). The suite holds the
  library's bound to the case's option where the bound is one.
- **A caller's object is told by its own type**, by `real` or `issubclass(type(x), ...)`, and
  never by `isinstance`, which believes `__class__`; each `__eq__` tells the other by
  `type(other) is`
  (`::test_a_type_is_told_by_the_objects_own_type_and_not_by_its_claim`,
  `::test_an_object_of_one_type_that_claims_another_is_taken_as_what_it_is`,
  `::test_a_value_and_a_format_are_unequal_to_an_object_that_claims_their_class`). Octets of a
  subclass are read through the built-in type's buffer, and a `bytearray` subclass's
  `__release_buffer__` is the host's one call of its own
  (`::test_a_subclass_of_octets_is_read_through_the_built_in_buffer_and_released_by_the_host`);
  a released `memoryview` is the host's `ValueError`
  (`::test_a_released_memoryview_is_the_hosts_value_error_from_every_read_and_write`).
- **A host value is read by what it holds**: an address's bits and zone by the member descriptors
  of the host's class, and a network's or an interface's fields from the instance dict that the
  `__dict__` descriptor of the host's class gives, walked by `dict.items` for a plain `str` key.
  No attribute of the value is looked up, and no property or method of the host's that looks one
  up is called: `int()`, `scope_id`, `prefixlen`, `network_address`, `network`, `max_prefixlen`,
  `==`, `hash` and `repr` of the value are not
  (`::test_a_host_value_is_written_by_what_it_holds_and_none_of_its_own_is_asked`,
  `::test_a_host_values_instance_dict_is_read_by_dicts_own_items`).
- **The bits and the prefix length a host's address or network holds are read as plain `int`s**,
  by `int.__index__`, so that no method of a caller's subclass of `int` is asked, and a slot
  outside the family's range is a `ValueError`
  (`::test_the_bits_and_the_prefix_length_a_host_value_holds_are_read_as_plain_ints`). A value
  that holds no slot is a `TypeError` with no context
  (`::test_a_host_value_that_holds_no_slot_is_a_type_error_with_no_context`), and a `HostPort`
  tells its host by its own type (`::test_a_host_and_port_tells_its_host_by_its_own_type`).
- **A named option is judged as a plain `str`, and held as one**, so that a subclass's `__eq__` and
  `__hash__` are never asked (`::test_a_named_option_is_judged_as_a_plain_str_and_held_as_one`).
  A boolean option of `None` is unset, as in 1.0.0
  (`::test_a_boolean_option_of_none_is_unset_as_in_1_0`).
- **A value's `repr` is the read that makes it, and evaluates to it**, and a format whose
  constructor refused has a `repr` that raises nothing
  (`::test_values_and_formats_pickle_and_compare_by_what_they_hold`,
  `::test_a_format_its_constructor_refused_has_a_repr_that_raises_nothing`).
- **No module holds a mutable value that callers share, and the imports are the standard library's
  and the family's** (`::test_no_module_holds_a_mutable_value_that_callers_share`,
  `::test_the_only_imports_are_the_standard_library_and_the_family`).
- **Every hint resolves, and the public surface is `__all__`, with each class's public members held
  exactly** (`::test_every_hint_resolves`, `::test_the_surface_is_what_all_names`,
  `::test_each_public_class_has_exactly_its_public_members`). The types of the reasons, of the
  constraints and of a host are public.
- **Every public class names `ltr8.internet` as its module**, a format's `ReadRefusal` and
  `WriteRefusal` among them, and the package and its `__qualname__` find it
  (`::test_every_public_class_names_the_package_and_is_found_by_its_name`).
- **A property of every code point is RFC 5892's by the host's Unicode**
  (`::test_every_code_point_has_the_property_of_the_hosts_unicode`).
- **Template expansion is section 3.2.1's, and unbounded**
  (`::test_expansion`, `::test_expansion_is_of_the_values_the_caller_gives`,
  `::test_expansion_is_unbounded_and_the_library_adds_no_limit_to_it`).
- **The README is true**: its examples run, and every name and figure is the library's
  (`test_readme.py`).
- **Nothing that `scripts/measure.py` searches is dearer than its budget, or not linear** (run by
  CI, and by hand after a change to a read).
