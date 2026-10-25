"""CLI tests: parsing and wiring only, no network.

A command that parses is not a command that works, but a command that fails to
parse cannot work at all. These pin the surface so a refactor cannot silently
rename a flag out from under an existing script.
"""

from __future__ import annotations

import pytest

from kataha.cli.main import build_parser


def test_top_level_commands_exist():
    p = build_parser()
    actions = [a for a in p._actions if a.dest == "command"]
    choices = set(actions[0].choices)
    assert {"cve", "hunt", "store"} <= choices


@pytest.mark.parametrize("argv", [
    ["cve", "patterns"],
    ["cve", "ingest", "--keyword", "mosquitto"],
    ["cve", "analog", "--repo", "o/r"],
    ["store", "status"],
    ["store", "list", "--status", "confirmed"],
    ["store", "import", "h1ops.db"],
    ["store", "curate", "--from", "data/curated.json"],
    ["hunt", "plan", "--platform", "hackerone", "--program", "foo"],
    ["hunt", "run", "--platform", "hackerone", "--program", "foo", "--commit"],
])
def test_commands_parse(argv):
    args = build_parser().parse_args(argv)
    assert callable(getattr(args, "func", None))


def test_unknown_platform_is_rejected_at_parse_time():
    with pytest.raises(SystemExit):
        build_parser().parse_args(["hunt", "plan", "--platform", "synack", "--program", "x"])


def test_hunt_run_defaults_are_conservative():
    args = build_parser().parse_args(["hunt", "run", "--platform", "hackerone", "--program", "x"])
    assert args.max_targets == 20
    assert args.commit is False, "recording must be opt-in"
    assert args.timeout == 15.0


def test_store_status_accepts_origin():
    args = build_parser().parse_args(["store", "status", "--origin", "hunt"])
    assert args.origin == "hunt"