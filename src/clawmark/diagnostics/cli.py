"""Thin CLI adapter over the shared diagnostic service."""

import argparse
import json
import math

from clawmark.backends.base import BACKENDS, DEFAULT_BACKEND
from clawmark.diagnostics.service import DoctorOptions, diagnose, render_report


def timeout_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be a number") from None
    if not math.isfinite(seconds) or not 0 < seconds <= 86400:
        raise argparse.ArgumentTypeError("timeout must be between 0 and 86400 seconds")
    return seconds


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--backend", choices=BACKENDS, default=DEFAULT_BACKEND)
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit one versioned JSON report",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Verify native startup; with --target, import and analyze a temporary copy",
    )
    parser.add_argument(
        "--target", metavar="PATH", help="Inspect a verified input snapshot"
    )
    parser.add_argument(
        "--require-provider",
        action="store_true",
        help="Make local provider configuration failures blocking",
    )
    parser.add_argument(
        "--timeout",
        type=timeout_seconds,
        default=60,
        metavar="SECONDS",
        help="Overall work deadline (default: 60), plus up to 10 seconds for probe cleanup",
    )


def run(args: argparse.Namespace) -> int:
    report = diagnose(
        DoctorOptions(
            backend=args.backend,
            probe=args.probe,
            target=args.target,
            require_provider=args.require_provider,
            timeout=args.timeout,
        )
    )
    print(json.dumps(report, indent=2) if args.json_output else render_report(report))
    return report["exit_code"]
