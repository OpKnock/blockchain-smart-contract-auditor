"""Command-line interface for the smart contract auditor."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .auditor import audit_source
from .parser import ParseError
from .report import render_markdown, write_report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="solidaudit",
        description="Static-analysis security auditor for a Solidity subset.",
    )
    parser.add_argument("source", help="path to a .sol file")
    parser.add_argument("--out", default="reports", help="output directory")
    args = parser.parse_args(argv)

    path = Path(args.source)
    if not path.exists():
        print(f"error: {path} does not exist", file=sys.stderr)
        return 1
    try:
        source = path.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return 1
    try:
        audit = audit_source(source)
    except ParseError as exc:
        print(f"error: parse failed: {exc}", file=sys.stderr)
        return 1
    write_report(audit, args.out)
    print(render_markdown(audit))
    print(f"\nreports written to {Path(args.out).resolve()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
