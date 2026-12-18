"""Command line interface for certdiff."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime
from typing import Any, Dict, Optional, Sequence

from certdiff import __version__
from certdiff.analyze import (
    analyze_bundle,
    diff_bundles,
    now_utc,
    parse_timestamp,
)
from certdiff.errors import CertdiffError
from certdiff.parser import load_valid_bundle, parse_bundle
from certdiff.render import (
    chain_to_dict,
    check_to_dict,
    diff_to_dict,
    inventory_to_dict,
    render_chain,
    render_check,
    render_diff,
    render_inventory,
    render_stats,
    stats_to_dict,
)


class CliParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        sys.stderr.write("certdiff: {}\n".format(message))
        raise SystemExit(2)


def dump_json(data: Dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(data, indent=2) + "\n")


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="emit JSON instead of text",
    )
    parser.add_argument(
        "--at",
        metavar="TIMESTAMP",
        default=argparse.SUPPRESS,
        help="reference time: YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ (default: now UTC)",
    )


def _common_parent() -> CliParser:
    parent = CliParser(add_help=False)
    _add_common(parent)
    return parent


def _add_bundle(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("bundle", metavar="BUNDLE", help="PEM bundle to audit")


def build_parser() -> CliParser:
    parser = CliParser(
        prog="certdiff",
        description=(
            "Offline X.509 chain auditor for PEM bundles: expiry windows, weak signature "
            "algorithms, chain order and hostname mismatch."
        ),
    )
    parser.add_argument("--version", action="version", version="certdiff {}".format(__version__))
    _add_common(parser)
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    inventory = subparsers.add_parser(
        "inventory",
        parents=[_common_parent()],
        help="print certificate fields and validity status",
        description=(
            "Print subject, issuer, serial, validity window, status, algorithms, extensions "
            "and SHA-256 fingerprint for every certificate in file order. Exits 2 if the "
            "bundle cannot be read or contains a malformed certificate."
        ),
    )
    _add_bundle(inventory)
    inventory.set_defaults(func=cmd_inventory)

    chain = subparsers.add_parser(
        "chain",
        parents=[_common_parent()],
        help="build chains and verify issuer signatures",
        description=(
            "Build a chain from every leaf certificate to its issuer, verify signatures "
            "offline and report completeness and bundle order. Exits 2 if the bundle cannot "
            "be read or contains a malformed certificate."
        ),
    )
    _add_bundle(chain)
    chain.set_defaults(func=cmd_chain)

    check = subparsers.add_parser(
        "check",
        parents=[_common_parent()],
        help="report expiry, chain, algorithm and hostname findings",
        description=(
            "Print one line per finding and exit 1 when any finding is reported (including "
            "parse errors), 0 when clean. Optional --hostname checks end-entity SANs."
        ),
    )
    _add_bundle(check)
    check.add_argument(
        "--hostname",
        metavar="NAME",
        default=None,
        help="check that a leaf certificate covers this DNS name or IP address",
    )
    check.set_defaults(func=cmd_check)

    stats = subparsers.add_parser(
        "stats",
        parents=[_common_parent()],
        help="print role, status, chain, algorithm and finding counts",
        description=(
            "Print certificate role and validity counts, chain count, algorithm counts, "
            "earliest expiry and finding totals. Exits 2 if the bundle cannot be read or "
            "contains a malformed certificate."
        ),
    )
    _add_bundle(stats)
    stats.set_defaults(func=cmd_stats)

    diff = subparsers.add_parser(
        "diff",
        parents=[_common_parent()],
        help="compare two bundles by subject and serial number",
        description=(
            "Report certificates added, removed or changed between two bundles. A changed "
            "certificate has the same subject and serial but a different SHA-256 fingerprint. "
            "Exits 1 when differences exist, 0 when identical, 2 on unreadable input."
        ),
    )
    diff.add_argument("old", metavar="OLD", help="baseline PEM bundle")
    diff.add_argument("new", metavar="NEW", help="updated PEM bundle")
    diff.set_defaults(func=cmd_diff)

    return parser


def _resolve_at(args: argparse.Namespace) -> datetime:
    value = getattr(args, "at", None)
    if value is None:
        return now_utc()
    return parse_timestamp(value)


def cmd_inventory(args: argparse.Namespace) -> int:
    at = _resolve_at(args)
    bundle = load_valid_bundle(args.bundle)
    if getattr(args, "json", False):
        dump_json(inventory_to_dict(bundle, at))
    else:
        sys.stdout.write(render_inventory(bundle, at))
    return 0


def cmd_chain(args: argparse.Namespace) -> int:
    at = _resolve_at(args)
    bundle = load_valid_bundle(args.bundle)
    analysis = analyze_bundle(bundle, at)
    if getattr(args, "json", False):
        dump_json(chain_to_dict(analysis))
    else:
        sys.stdout.write(render_chain(analysis))
    return 0


def cmd_check(args: argparse.Namespace) -> int:
    at = _resolve_at(args)
    bundle = parse_bundle(args.bundle)
    analysis = analyze_bundle(bundle, at, hostname=args.hostname)
    if getattr(args, "json", False):
        dump_json(check_to_dict(analysis))
    else:
        sys.stdout.write(render_check(analysis))
    return 0 if not analysis.findings else 1


def cmd_stats(args: argparse.Namespace) -> int:
    at = _resolve_at(args)
    bundle = load_valid_bundle(args.bundle)
    analysis = analyze_bundle(bundle, at)
    if getattr(args, "json", False):
        dump_json(stats_to_dict(analysis))
    else:
        sys.stdout.write(render_stats(analysis))
    return 0


def cmd_diff(args: argparse.Namespace) -> int:
    at = _resolve_at(args)
    old = load_valid_bundle(args.old)
    new = load_valid_bundle(args.new)
    result = diff_bundles(old, new)
    if getattr(args, "json", False):
        dump_json(diff_to_dict(result, at))
    else:
        sys.stdout.write(render_diff(result))
    return 1 if result.changes else 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if not getattr(args, "command", None):
        parser.error("a command is required (inventory, check, chain, stats, diff)")
    try:
        return int(args.func(args))
    except CertdiffError as exc:
        sys.stderr.write("certdiff: {}\n".format(exc))
        return 2
