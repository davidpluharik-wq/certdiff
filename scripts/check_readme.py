#!/usr/bin/env python3
"""Verify that every console block in README.md matches real output."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"


def console_blocks(text: str) -> List[str]:
    parts = text.split("```console\n")
    return [part.split("```")[0] for part in parts[1:]]


def run(*args: str, expect: int) -> str:
    proc = subprocess.run(
        [sys.executable, "-m", "certdiff", *args],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    if proc.returncode != expect:
        raise SystemExit(
            "command exited {}, expected {}: certdiff {}\n{}".format(
                proc.returncode, expect, " ".join(args), proc.stderr
            )
        )
    return proc.stdout


def expected_blocks() -> List[Tuple[str, str]]:
    at = "2026-12-18T00:00:00Z"
    specs = [
        (
            "clean-check",
            ("check", "examples/clean.pem", "--at", at, "--hostname", "www.example.test"),
            0,
            "$ certdiff check examples/clean.pem --at 2026-12-18T00:00:00Z --hostname www.example.test\n",
        ),
        (
            "ecdsa-check",
            ("check", "examples/ecdsa.pem", "--at", at, "--hostname", "api.wild.example.test"),
            0,
            "$ certdiff check examples/ecdsa.pem --at 2026-12-18T00:00:00Z --hostname api.wild.example.test\n",
        ),
        (
            "issues-check",
            ("check", "examples/issues.pem", "--at", at, "--hostname", "www.example.test"),
            1,
            "$ certdiff check examples/issues.pem --at 2026-12-18T00:00:00Z --hostname www.example.test\n",
        ),
        (
            "missing-check",
            ("check", "examples/missing.pem", "--at", at, "--hostname", "www.example.test"),
            1,
            "$ certdiff check examples/missing.pem --at 2026-12-18T00:00:00Z --hostname www.example.test\n",
        ),
        (
            "broken-check",
            ("check", "examples/broken.pem", "--at", at),
            1,
            "$ certdiff check examples/broken.pem --at 2026-12-18T00:00:00Z\n",
        ),
        (
            "ecdsa-inventory",
            ("inventory", "examples/ecdsa.pem", "--at", at),
            0,
            "$ certdiff inventory examples/ecdsa.pem --at 2026-12-18T00:00:00Z\n",
        ),
        (
            "clean-chain",
            ("chain", "examples/clean.pem", "--at", at),
            0,
            "$ certdiff chain examples/clean.pem --at 2026-12-18T00:00:00Z\n",
        ),
        (
            "issues-stats",
            ("stats", "examples/issues.pem", "--at", at),
            0,
            "$ certdiff stats examples/issues.pem --at 2026-12-18T00:00:00Z\n",
        ),
        (
            "clean-diff",
            ("diff", "examples/clean.pem", "examples/clean.pem", "--at", at),
            0,
            "$ certdiff diff examples/clean.pem examples/clean.pem --at 2026-12-18T00:00:00Z\n",
        ),
        (
            "different-diff",
            ("diff", "examples/ecdsa.pem", "examples/clean.pem", "--at", at),
            1,
            "$ certdiff diff examples/ecdsa.pem examples/clean.pem --at 2026-12-18T00:00:00Z\n",
        ),
        (
            "version",
            ("--version",),
            0,
            "$ certdiff --version\n",
        ),
    ]
    return [(label, command + run(*args, expect=expect)) for label, args, expect, command in specs]


def _closest(blocks: List[str], wanted: str) -> str:
    def score(block: str) -> int:
        return len(set(block.splitlines()) & set(wanted.splitlines()))

    return max(blocks, key=score)


def main() -> int:
    documented = console_blocks(README.read_text(encoding="utf-8"))
    expected = expected_blocks()
    failures = 0
    checked = 0
    for label, wanted in expected:
        if wanted not in documented:
            failures += 1
            print("DRIFT  {}".format(label))
            if documented:
                closest = _closest(documented, wanted)
                for real, shown in zip(wanted.splitlines(), closest.splitlines()):
                    if real != shown:
                        print("   real:   {}".format(real))
                        print("   README: {}".format(shown))
            continue
        checked += 1
    print("{} of {} documented command blocks match real output".format(checked, len(expected)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
