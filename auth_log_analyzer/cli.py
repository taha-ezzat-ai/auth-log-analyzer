
"""Command-line entry point for the auth log analyzer."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

from .detect import analyze_events
from .parser import parse_file
from .report import format_csv, format_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Parse a synthetic sshd-style auth log and report simple patterns. "
            "Use only logs you created or a lab machine you own. "
            "Do not commit real university or family logs."
        )
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to the log file (see samples/auth.log).",
    )
    parser.add_argument(
        "--threshold-fails",
        type=int,
        default=8,
        help="Flag an IP or username with at least this many failures (default: 8).",
    )
    parser.add_argument(
        "--burst-window",
        type=int,
        default=120,
        help="Seconds to look back for failures before a success (default: 120).",
    )
    parser.add_argument(
        "--csv",
        type=Path,
        default=None,
        help="If set, also write findings to this CSV file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.logfile.is_file():
        print(f"Log file not found: {args.logfile}", file=sys.stderr)
        return 1
    if args.threshold_fails < 1:
        print("The failure threshold must be at least 1.", file=sys.stderr)
        return 1

    events = parse_file(args.logfile)
    analysis = analyze_events(
        events,
        fail_threshold=args.threshold_fails,
        burst_window_seconds=args.burst_window,
    )
    print(format_report(analysis, fail_threshold=args.threshold_fails))

    if args.csv is not None:
        args.csv.write_text(format_csv(analysis), encoding="utf-8")
        print(f"\nWrote CSV findings to {args.csv}")
    return 0
