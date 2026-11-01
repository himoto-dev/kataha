"""kataha entrypoint.

    python -m kataha.cli.main hunt plan --platform hackerone --program foo
    python -m kataha.cli.main store status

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

    from kataha.cli import (
        cmd_chain,
        cmd_cve,
        cmd_enum,
        cmd_firmdiff,
        cmd_hunt,
        cmd_pipeline,
        cmd_probe,
        cmd_store,
        cmd_surface,
    )

    cmd_chain.add_parser(sub)
    cmd_cve.add_parser(sub)
    cmd_enum.add_parser(sub)
    cmd_hunt.add_parser(sub)
    cmd_store.add_parser(sub)
    cmd_surface.add_parser(sub)
    cmd_probe.add_parser(sub)
    cmd_pipeline.add_parser(sub)
    cmd_firmdiff.add_parser(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    from kataha.cli._console import configure

    configure()
    args = build_parser().parse_args(argv)
    func = getattr(args, "func", None)
    if func is None:
        print("no subcommand", file=sys.stderr)
        return 2
    return int(func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())
