"""kataha entrypoint.

    python -m kataha.cli.main cve patterns

Kept deliberately thin: build the parser, dispatch, translate the return code.
Any command that needs logic calls a service.
"""

from __future__ import annotations

import argparse
import sys

from kataha import __version__


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kataha",
        description="Kataha -- vulnerability research engine",
    )
    p.add_argument("--version", action="version", version=f"kataha {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    from kataha.cli import cmd_cve

    cmd_cve.add_parser(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        print("no subcommand", file=sys.stderr)
        return 2
    return int(func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
