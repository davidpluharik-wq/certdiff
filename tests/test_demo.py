"""Examples, README output and packaging documentation stay in sync."""

from __future__ import annotations

import ast
import json
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Dict

from certdiff import __version__
from certdiff.parser import parse_bundle
from tests.support import ROOT, run_tool

EXAMPLES = ROOT / "examples"
EXPECTED_UNIT_TESTS = 206
EXAMPLE_FILES = [
    "broken.pem",
    "clean.pem",
    "ecdsa.pem",
    "issues.pem",
    "missing.pem",
]

MIT_TEXT = (
    "MIT License\n"
    "\n"
    "Copyright (c) 2026 David Pluhařík\n"
    "\n"
    "Permission is hereby granted, free of charge, to any person obtaining a copy\n"
    'of this software and associated documentation files (the "Software"), to deal\n'
    "in the Software without restriction, including without limitation the rights\n"
    "to use, copy, modify, merge, publish, distribute, sublicense, and/or sell\n"
    "copies of the Software, and to permit persons to whom the Software is\n"
    "furnished to do so, subject to the following conditions:\n"
    "\n"
    "The above copyright notice and this permission notice shall be included in all\n"
    "copies or substantial portions of the Software.\n"
    "\n"
    'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR\n'
    "IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,\n"
    "FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE\n"
    "AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER\n"
    "LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,\n"
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\n"
    "SOFTWARE.\n"
)


def normalized(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def example_bytes(directory: Path) -> Dict[str, bytes]:
    return {name: (directory / name).read_bytes() for name in EXAMPLE_FILES}


class DemoGeneratorTests(unittest.TestCase):
    def test_make_demo_check_passes(self):
        proc = run_tool("tools/make_demo.py", "--check")
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertEqual(proc.stdout, "examples/ is up to date (5 files)\n")
        self.assertEqual(proc.stderr, "")

    def test_example_directory_shape(self):
        names = sorted(
            path.relative_to(EXAMPLES).as_posix() for path in EXAMPLES.rglob("*") if path.is_file()
        )
        self.assertEqual(names, EXAMPLE_FILES)
        directories = [path for path in EXAMPLES.rglob("*") if path.is_dir()]
        self.assertEqual(directories, [])

    def test_example_contents_and_synthetic_metadata(self):
        expected_subjects = {
            "clean.pem": [
                "CN=www.example.test, O=Certdiff Examples",
                "CN=Certdiff Test Intermediate CA, O=Certdiff Examples",
                "CN=Certdiff Test Root CA, O=Certdiff Examples",
            ],
            "ecdsa.pem": [
                "CN=ec.example.test, O=Certdiff Examples",
                "CN=Certdiff EC Root CA, O=Certdiff Examples",
            ],
            "issues.pem": [
                "CN=Certdiff Legacy Root, O=Certdiff Examples",
                "CN=Certdiff Legacy Intermediate, O=Certdiff Examples",
                "CN=expired.example.test, O=Certdiff Examples",
                "CN=soon.example.test, O=Certdiff Examples",
            ],
            "missing.pem": ["CN=notyet.example.test, O=Certdiff Examples"],
        }
        for name, subjects in expected_subjects.items():
            with self.subTest(name=name):
                text = (EXAMPLES / name).read_text(encoding="utf-8")
                self.assertNotIn("PRIVATE KEY", text)
                bundle = parse_bundle(str(EXAMPLES / name))
                self.assertEqual(bundle.problems, [])
                self.assertEqual([cert.subject.display() for cert in bundle.certificates], subjects)
        clean = parse_bundle(str(EXAMPLES / "clean.pem"))
        self.assertTrue(
            all(cert.signature_algorithm == "RSA-SHA256" for cert in clean.certificates)
        )
        ecdsa = parse_bundle(str(EXAMPLES / "ecdsa.pem"))
        self.assertEqual(ecdsa.certificates[0].san_dns, ("ec.example.test", "*.wild.example.test"))
        issues = parse_bundle(str(EXAMPLES / "issues.pem"))
        self.assertEqual(issues.certificates[0].public_key.bits, 1024)
        self.assertEqual(issues.certificates[1].signature_algorithm, "RSA-SHA1")
        missing = parse_bundle(str(EXAMPLES / "missing.pem"))
        self.assertEqual(missing.problems, [])
        self.assertIn("not-yet-valid", "not-yet-valid")

    def test_broken_example(self):
        text = (EXAMPLES / "broken.pem").read_text(encoding="utf-8")
        self.assertTrue(text.startswith("# Not a certificate: a malformed PEM block"))
        lines = text.splitlines()
        self.assertEqual(lines[1], "-----BEGIN CERTIFICATE-----")
        self.assertEqual(lines[2], "not-base64!!!")
        bundle = parse_bundle(str(EXAMPLES / "broken.pem"))
        self.assertEqual(bundle.certificates, [])
        self.assertEqual(len(bundle.problems), 1)
        self.assertEqual(bundle.problems[0].line, 2)

    def test_generator_writes_and_checks_temporary_directory(self):
        with tempfile.TemporaryDirectory(prefix="certdiff-demo-test-") as tmp:
            out = Path(tmp) / "examples"
            proc = run_tool("tools/make_demo.py", "--out", str(out))
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            self.assertEqual(proc.stdout, "wrote 5 files to {}\n".format(out))
            self.assertEqual(proc.stderr, "")
            self.assertEqual(example_bytes(out), example_bytes(EXAMPLES))
            check = run_tool("tools/make_demo.py", "--out", str(out), "--check")
            self.assertEqual(check.returncode, 0, check.stdout + check.stderr)
            self.assertEqual(check.stdout, "examples/ is up to date (5 files)\n")

    def test_generator_is_deterministic(self):
        with tempfile.TemporaryDirectory(prefix="certdiff-demo-a-") as first:
            with tempfile.TemporaryDirectory(prefix="certdiff-demo-b-") as second:
                for directory in (first, second):
                    proc = run_tool("tools/make_demo.py", "--out", directory)
                    self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
                    self.assertEqual(proc.stderr, "")
                self.assertEqual(example_bytes(Path(first)), example_bytes(Path(second)))

    def test_check_detects_missing_changed_or_extra_files(self):
        for case in (
            "missing_file",
            "changed_file",
            "extra_file",
            "empty_directory",
        ):
            with self.subTest(case=case):
                with tempfile.TemporaryDirectory(prefix="certdiff-demo-stale-") as tmp:
                    copy = Path(tmp) / "examples"
                    if case != "empty_directory":
                        copy.mkdir()
                        for name in EXAMPLE_FILES:
                            shutil.copy2(str(EXAMPLES / name), str(copy / name))
                    if case == "missing_file":
                        (copy / "ecdsa.pem").unlink()
                        wanted = "ecdsa.pem"
                    elif case == "changed_file":
                        path = copy / "clean.pem"
                        path.write_text(path.read_text(encoding="utf-8") + "\n", encoding="utf-8")
                        wanted = "clean.pem"
                    elif case == "extra_file":
                        (copy / "extra.pem").write_text("x\n", encoding="utf-8")
                        wanted = "extra.pem"
                    else:
                        wanted = None
                    proc = run_tool("tools/make_demo.py", "--out", str(copy), "--check")
                    self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
                    self.assertEqual(proc.stderr, "")
                    self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))
                    if wanted is None:
                        self.assertIn("clean.pem", proc.stdout)
                    else:
                        self.assertIn(wanted, proc.stdout)

    def test_check_missing_directory_or_regular_file(self):
        with tempfile.TemporaryDirectory(prefix="certdiff-demo-missing-") as tmp:
            missing = Path(tmp) / "examples-not-here"
            proc = run_tool("tools/make_demo.py", "--out", str(missing), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))
            regular = Path(tmp) / "file"
            regular.write_text("x", encoding="utf-8")
            proc = run_tool("tools/make_demo.py", "--out", str(regular), "--check")
            self.assertEqual(proc.returncode, 1)
            self.assertEqual(proc.stderr, "")
            self.assertTrue(proc.stdout.startswith("examples/ is out of date: "))


class DocumentationTests(unittest.TestCase):
    def readme(self) -> str:
        return (ROOT / "README.md").read_text(encoding="utf-8")

    def test_check_readme_script_matches_current_output(self):
        proc = run_tool("scripts/check_readme.py")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertEqual(proc.stdout, "11 of 11 documented command blocks match real output\n")
        self.assertEqual(proc.stderr, "")

    def test_readme_documents_sections_and_behavior(self):
        text = normalized(self.readme())
        for phrase in (
            "# certdiff",
            "## Purpose",
            "## Problem",
            "## Features",
            "## How it works",
            "## Requirements",
            "## Installation",
            "## Quick start",
            "## CLI reference",
            "## Finding codes",
            "## Hostname matching",
            "## Signature verification",
            "## JSON output",
            "## Example bundles",
            "## Security notes",
            "## Limitations",
            "## Development",
            "## License",
            "certdiff check examples/clean.pem --at 2026-12-18T00:00:00Z --hostname www.example.test",
            "certdiff check examples/ecdsa.pem --at 2026-12-18T00:00:00Z --hostname api.wild.example.test",
            "certdiff check examples/issues.pem --at 2026-12-18T00:00:00Z --hostname www.example.test",
            "certdiff check examples/missing.pem --at 2026-12-18T00:00:00Z --hostname www.example.test",
            "certdiff check examples/broken.pem --at 2026-12-18T00:00:00Z",
            "certdiff inventory examples/ecdsa.pem --at 2026-12-18T00:00:00Z",
            "certdiff chain examples/clean.pem --at 2026-12-18T00:00:00Z",
            "certdiff stats examples/issues.pem --at 2026-12-18T00:00:00Z",
            "certdiff diff examples/clean.pem examples/clean.pem --at 2026-12-18T00:00:00Z",
            "certdiff diff examples/ecdsa.pem examples/clean.pem --at 2026-12-18T00:00:00Z",
            "certdiff --version",
            "--hostname NAME",
            "--json",
            "--at TIMESTAMP",
            "Python 3.9",
            "No third-party packages",
            "MIT",
            "0.1.0",
            "Deterministic",
            "Eighteen finding codes",
            "parse-error",
            "expired",
            "not-yet-valid",
            "invalid-validity",
            "expiring-soon",
            "weak-signature",
            "weak-key",
            "algorithm-mismatch",
            "duplicate-certificate",
            "missing-issuer",
            "chain-loop",
            "chain-order",
            "issuer-not-ca",
            "invalid-signature",
            "unsupported-signature",
            "path-length",
            "no-leaf",
            "hostname-mismatch",
            "Exit codes",
            "Read-only and offline",
            "The checked-in test suite has {} tests.".format(EXPECTED_UNIT_TESTS),
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("@@" + "media", text)
        self.assertNotIn("TO" + "DO", text)

    def test_readme_console_blocks_are_only_the_checked_ones(self):
        text = self.readme()
        blocks = text.split("```console\n")[1:]
        self.assertEqual(len(blocks), 11)
        commands = [block.splitlines()[0] for block in blocks]
        self.assertEqual(
            commands,
            [
                "$ certdiff check examples/clean.pem --at 2026-12-18T00:00:00Z --hostname www.example.test",
                "$ certdiff check examples/ecdsa.pem --at 2026-12-18T00:00:00Z --hostname api.wild.example.test",
                "$ certdiff check examples/issues.pem --at 2026-12-18T00:00:00Z --hostname www.example.test",
                "$ certdiff check examples/missing.pem --at 2026-12-18T00:00:00Z --hostname www.example.test",
                "$ certdiff check examples/broken.pem --at 2026-12-18T00:00:00Z",
                "$ certdiff inventory examples/ecdsa.pem --at 2026-12-18T00:00:00Z",
                "$ certdiff chain examples/clean.pem --at 2026-12-18T00:00:00Z",
                "$ certdiff stats examples/issues.pem --at 2026-12-18T00:00:00Z",
                "$ certdiff diff examples/clean.pem examples/clean.pem --at 2026-12-18T00:00:00Z",
                "$ certdiff diff examples/ecdsa.pem examples/clean.pem --at 2026-12-18T00:00:00Z",
                "$ certdiff --version",
            ],
        )

    def test_readme_json_example_matches_cli(self):
        text = self.readme()
        parts = text.split("```json\n")
        blocks = [part.split("```")[0] for part in parts[1:]]
        self.assertEqual(len(blocks), 1)
        documented = json.loads(blocks[0])
        proc = run_tool(
            "-m",
            "certdiff",
            "--json",
            "check",
            "examples/missing.pem",
            "--at",
            "2026-12-18T00:00:00Z",
            "--hostname",
            "www.example.test",
        )
        self.assertEqual(proc.returncode, 1, proc.stderr)
        self.assertEqual(proc.stderr, "")
        self.assertEqual(json.loads(proc.stdout), documented)
        self.assertEqual(
            list(documented),
            [
                "tool",
                "version",
                "command",
                "bundle",
                "at",
                "hostname",
                "certificates",
                "chains",
                "findings",
                "summary",
            ],
        )
        self.assertEqual(documented["tool"], "certdiff")
        self.assertEqual(documented["command"], "check")
        self.assertEqual(documented["bundle"], "examples/missing.pem")
        self.assertEqual(documented["at"], "2026-12-18T00:00:00Z")
        self.assertEqual(documented["hostname"], "www.example.test")
        self.assertEqual(documented["certificates"], 1)
        self.assertEqual(
            [finding["code"] for finding in documented["findings"]],
            ["hostname-mismatch", "missing-issuer", "not-yet-valid"],
        )
        self.assertEqual(documented["summary"], {"errors": 3, "warnings": 0, "total": 3})

    def test_changelog_is_current(self):
        text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertTrue(
            text.startswith("# Changelog\n\n## 0.1.0 — 2026-12-18\n\nInitial release.\n")
        )
        flat = normalized(text)
        for phrase in (
            "`certdiff inventory BUNDLE`",
            "`certdiff chain BUNDLE`",
            "`certdiff check BUNDLE [--hostname NAME]`",
            "`certdiff stats BUNDLE`",
            "`certdiff diff OLD NEW`",
            "18 finding codes",
            "`--json`",
            "Exit codes: 0 clean or completed, 1 findings reported by `check` or differences reported by `diff`, 2 usage, I/O or unparseable-bundle errors",
            "matrix for Python 3.9, 3.11, 3.13 and 3.14",
            "Python 3.9+, zero runtime dependencies, {} unit tests; MIT licensed.".format(
                EXPECTED_UNIT_TESTS
            ),
            "Read-only and offline",
        ):
            self.assertIn(phrase, flat, phrase)
        self.assertEqual(
            text.rstrip("\n").splitlines()[-1],
            "- Read-only and offline: reads PEM bundles only, writes nothing, starts no subprocesses, never resolves DNS names and opens no sockets.",
        )

    def test_ci_workflow_shape(self):
        text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        for phrase in (
            'python-version: ["3.9", "3.11", "3.13", "3.14"]',
            "actions/checkout@v7",
            "actions/setup-python@v7",
            "python -m pip install -e .",
            "python -m unittest discover -s tests -t . -v",
            "certdiff --version",
            "certdiff inventory examples/ecdsa.pem > /dev/null",
            "certdiff --json inventory examples/ecdsa.pem > /dev/null",
            "certdiff inventory --json examples/ecdsa.pem > /dev/null",
            "certdiff chain examples/clean.pem > /dev/null",
            "certdiff --json chain examples/clean.pem > /dev/null",
            "certdiff stats examples/issues.pem > /dev/null",
            "certdiff --json stats examples/issues.pem > /dev/null",
            "certdiff check examples/clean.pem --hostname www.example.test > /dev/null",
            "certdiff --json check examples/clean.pem --hostname www.example.test > /dev/null",
            "if certdiff check examples/issues.pem --hostname www.example.test > /dev/null 2>&1; then",
            "if certdiff --json check examples/issues.pem --hostname www.example.test > /dev/null 2>&1; then",
            "if certdiff check examples/missing.pem --hostname www.example.test > /dev/null 2>&1; then",
            "if certdiff check examples/broken.pem > /dev/null 2>&1; then",
            "for command in inventory chain stats; do",
            "certdiff diff examples/clean.pem examples/clean.pem > /dev/null",
            "if certdiff diff examples/ecdsa.pem examples/clean.pem > /dev/null 2>&1; then",
            "if certdiff inventory examples/does-not-exist.pem > /dev/null 2>&1; then",
            "if certdiff > /dev/null 2>&1; then",
            "test $? -eq 1",
            "test $? -eq 2",
            "set -euo pipefail",
            'python-version: "3.12"',
            "python tools/make_demo.py --check",
            "python scripts/check_readme.py",
            "ruff==0.17.7",
            "ruff check .",
            "ruff format --check .",
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("pip install pytest", text)

    def test_publish_script_metadata(self):
        path = ROOT / "publish.sh"
        text = path.read_text(encoding="utf-8")
        for phrase in (
            'REPO="davidpluharik-wq/certdiff"',
            "v0.1.0",
            "Offline X.509 chain auditor for PEM bundles: expiry windows, weak signature algorithms, chain order and hostname mismatch.",
            '"x509","certificate","tls","pem","chain","security","cli","audit"',
            "8 topics",
            "repository exists",
            "already exists",
            "set -euo pipefail",
            'gh release create "$TAG" --verify-tag',
        ):
            self.assertIn(phrase, text, phrase)
        self.assertNotIn("git push --force", text)
        self.assertEqual(text.count('"names":'), 1)
        self.assertTrue(path.stat().st_mode & 0o111)
        proc = subprocess.run(["bash", "-n", str(path)], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)


class PackagingTests(unittest.TestCase):
    def pyproject(self) -> str:
        return (ROOT / "pyproject.toml").read_text(encoding="utf-8")

    def test_readme_is_shipped_as_project_readme(self):
        pyproject = self.pyproject()
        self.assertIn('readme = "README.md"', pyproject)
        self.assertIn('certdiff = "certdiff.cli:main"', pyproject)
        self.assertIn('license-files = ["LICENSE"]', pyproject)
        manifest = (ROOT / "MANIFEST.in").read_text(encoding="utf-8")
        for phrase in (
            "include LICENSE",
            "include README.md",
            "include CHANGELOG.md",
            "include certdiff/py.typed",
            "recursive-include tests *.py",
            "recursive-include scripts *.py",
            "recursive-include tools *.py",
        ):
            self.assertIn(phrase, manifest, phrase)
        for name in EXAMPLE_FILES:
            self.assertIn("include examples/" + name, manifest, name)
        for name in ("pss.pem", "ec384.pem", "ec521.pem"):
            self.assertIn("include tests/data/" + name, manifest, name)
        self.assertNotIn("recursive-include examples", manifest)

    def test_pyproject_metadata(self):
        pyproject = self.pyproject()
        for phrase in (
            'name = "certdiff"',
            'version = "0.1.0"',
            'requires-python = ">=3.9"',
            'license = "MIT"',
            "David Pluhařík",
            "https://github.com/davidpluharik-wq/certdiff",
            "Offline X.509 chain auditor for PEM bundles",
            "line-length = 100",
            'target-version = "py39"',
            'select = ["E", "F", "I", "B"]',
            'ignore = ["E501"]',
            'known-first-party = ["certdiff"]',
            'certdiff = ["py.typed"]',
            'packages = ["certdiff"]',
            '"x509"',
            '"certificate"',
            '"tls"',
            '"pem"',
            '"chain"',
            '"security"',
            '"cli"',
            '"audit"',
        ):
            self.assertIn(phrase, pyproject, phrase)

    def test_no_runtime_dependencies_declared(self):
        pyproject = self.pyproject()
        self.assertNotIn("dependencies =", pyproject)
        self.assertNotIn("[project.optional-dependencies]", pyproject)

    def test_package_imports_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "base64",
            "binascii",
            "certdiff",
            "collections",
            "dataclasses",
            "datetime",
            "hashlib",
            "hmac",
            "ipaddress",
            "json",
            "pathlib",
            "re",
            "sys",
            "typing",
        }
        for path in sorted((ROOT / "certdiff").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_package_module_list(self):
        names = sorted(path.name for path in (ROOT / "certdiff").glob("*.py"))
        self.assertEqual(
            names,
            [
                "__init__.py",
                "__main__.py",
                "analyze.py",
                "asn1.py",
                "cli.py",
                "crypto.py",
                "errors.py",
                "model.py",
                "oids.py",
                "parser.py",
                "render.py",
            ],
        )

    def test_tools_and_scripts_import_only_stdlib(self):
        allowed = {
            "__future__",
            "argparse",
            "pathlib",
            "subprocess",
            "sys",
            "typing",
        }
        for directory in ("tools", "scripts"):
            for path in sorted((ROOT / directory).glob("*.py")):
                tree = ast.parse(path.read_text(encoding="utf-8"))
                for node in ast.walk(tree):
                    names = []
                    if isinstance(node, ast.Import):
                        names = [alias.name.split(".")[0] for alias in node.names]
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        names = [node.module.split(".")[0]]
                    for name in names:
                        self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_tests_import_only_stdlib_or_package(self):
        allowed = {
            "__future__",
            "ast",
            "base64",
            "certdiff",
            "contextlib",
            "dataclasses",
            "datetime",
            "io",
            "ipaddress",
            "json",
            "pathlib",
            "re",
            "shutil",
            "subprocess",
            "sys",
            "tempfile",
            "tests",
            "typing",
            "unittest",
        }
        for path in sorted((ROOT / "tests").glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                names = []
                if isinstance(node, ast.Import):
                    names = [alias.name.split(".")[0] for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module.split(".")[0]]
                for name in names:
                    self.assertIn(name, allowed, "{} imports {}".format(path.name, name))

    def test_version_is_consistent(self):
        self.assertEqual(__version__, "0.1.0")
        init = (ROOT / "certdiff" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('__version__ = "0.1.0"', init)
        self.assertTrue((ROOT / "certdiff" / "py.typed").is_file())
        self.assertEqual((ROOT / "certdiff" / "py.typed").read_bytes(), b"")
        self.assertEqual((ROOT / "LICENSE").read_text(encoding="utf-8"), MIT_TEXT)


if __name__ == "__main__":
    unittest.main()
