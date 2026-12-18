"""End-to-end command line behavior, exit codes and error reporting."""

from __future__ import annotations

import json
import unittest

from certdiff import __version__
from tests import builders as b
from tests.support import AT_TEXT, EXAMPLES, TempDirTestCase, invoke_cli, run_cli, run_tool


class BasicCliTests(TempDirTestCase):
    def test_version_module_and_console_entry(self):
        proc = run_cli("--version")
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout, "certdiff {}\n".format(__version__))
        self.assertEqual(proc.stderr, "")
        proc2 = run_tool(
            "-c", "import sys; from certdiff.cli import main; sys.exit(main(['--version']))"
        )
        self.assertEqual(proc2.returncode, 0)
        self.assertEqual(proc2.stdout, "certdiff 0.1.0\n")
        self.assertEqual(__version__, "0.1.0")

    def test_help_lists_commands_and_options(self):
        proc = run_cli("--help")
        self.assertEqual(proc.returncode, 0)
        self.assertIn("usage: certdiff", proc.stdout)
        self.assertIn("inventory", proc.stdout)
        self.assertIn("check", proc.stdout)
        self.assertIn("chain", proc.stdout)
        self.assertIn("stats", proc.stdout)
        self.assertIn("diff", proc.stdout)
        self.assertIn("--json", proc.stdout)
        self.assertIn("--at", proc.stdout)
        self.assertIn("--version", proc.stdout)
        self.assertEqual(proc.stderr, "")
        for sub in ("inventory", "chain", "check", "stats", "diff"):
            with self.subTest(sub=sub):
                help_proc = run_cli(sub, "--help")
                self.assertEqual(help_proc.returncode, 0)
                self.assertIn("usage: certdiff {}".format(sub), help_proc.stdout)
                self.assertEqual(help_proc.stderr, "")

    def test_no_command_is_usage_error(self):
        code, out, err = invoke_cli()
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("certdiff: a command is required", err)
        self.assertIn("inventory, check, chain, stats, diff", err)

    def test_unknown_command_and_missing_arguments(self):
        for args, needle in (
            (("frobnicate",), "invalid choice"),
            (("inventory",), "required: BUNDLE"),
            (("inventory", "a", "b"), "unrecognized arguments"),
            (("check",), "required: BUNDLE"),
            (("check", "--hostname", "x"), "required: BUNDLE"),
            (("chain",), "required: BUNDLE"),
            (("stats",), "required: BUNDLE"),
            (("diff",), "required: OLD"),
            (("diff", "one"), "required: NEW"),
            (("diff", "one", "two", "three"), "unrecognized arguments"),
            (("inventory", "--unknown", "x"), "unrecognized arguments"),
        ):
            with self.subTest(args=args):
                code, out, err = invoke_cli(*args)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("certdiff: "), err)
                self.assertIn(needle, err)

    def test_invalid_at_timestamp(self):
        for args in (
            ("check", "examples/clean.pem", "--at", "not-a-date"),
            ("--at", "2026-13-40", "inventory", "examples/clean.pem"),
            ("stats", "examples/clean.pem", "--at", "2026-12-18T00:00:00"),
        ):
            with self.subTest(args=args):
                code, out, err = invoke_cli(*args)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("certdiff: invalid --at timestamp", err)

    def test_empty_hostname_is_usage_error(self):
        code, out, err = invoke_cli(
            "check", "examples/clean.pem", "--at", AT_TEXT, "--hostname", ""
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "certdiff: hostname must not be empty\n")

    def test_missing_file_directory_and_non_utf8(self):
        missing = str(self.tmp / "nope.pem")
        for args, needle in (
            (("inventory", missing), "no such file or directory"),
            (("check", missing), "no such file or directory"),
            (("chain", missing), "no such file or directory"),
            (("stats", missing), "no such file or directory"),
            (("diff", missing, "examples/clean.pem"), "no such file or directory"),
            (("inventory", str(self.tmp)), "is a directory"),
        ):
            with self.subTest(args=args):
                code, out, err = invoke_cli(*args)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("certdiff: cannot read "), err)
                self.assertIn(needle, err)
        bad = self.write("bad-utf8.pem", b"\xff\xfe\x00")
        code, out, err = invoke_cli("inventory", bad)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("is not valid UTF-8", err)

    def test_no_certificate_blocks_error(self):
        path = self.write("not-a-bundle.pem", "hello\nworld\n")
        for command in ("inventory", "chain", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command, path)
                self.assertEqual((code, out), (2, ""))
                self.assertEqual(err, "certdiff: {}: no CERTIFICATE blocks found\n".format(path))
        code, out, err = invoke_cli("check", path)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("no CERTIFICATE blocks found", err)


class CommandResultTests(TempDirTestCase):
    def test_check_clean_examples(self):
        for name, hostname in (
            ("clean.pem", "www.example.test"),
            ("ecdsa.pem", "api.wild.example.test"),
        ):
            with self.subTest(name=name):
                code, out, err = invoke_cli(
                    "check", "examples/" + name, "--at", AT_TEXT, "--hostname", hostname
                )
                self.assertEqual(code, 0)
                self.assertEqual(err, "")
                self.assertTrue(out.startswith("no findings ("))
                self.assertNotIn("error", out)

    def test_check_without_hostname_on_clean(self):
        code, out, err = invoke_cli("check", "examples/clean.pem", "--at", AT_TEXT)
        self.assertEqual(code, 0)
        self.assertEqual(out, "no findings (3 certificates, 1 chain)\n")
        self.assertEqual(err, "")

    def test_check_issues_example(self):
        code, out, err = invoke_cli(
            "check", "examples/issues.pem", "--at", AT_TEXT, "--hostname", "www.example.test"
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertTrue(out.endswith("9 findings: 6 errors, 3 warnings\n"))
        self.assertIn("examples/issues.pem:1: error path-length:", out)
        self.assertIn("examples/issues.pem:16: warning weak-signature:", out)
        self.assertIn("examples/issues.pem:34: error expired:", out)
        self.assertIn("examples/issues.pem:56: warning expiring-soon:", out)

    def test_check_missing_example(self):
        code, out, err = invoke_cli(
            "check", "examples/missing.pem", "--at", AT_TEXT, "--hostname", "www.example.test"
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertTrue(out.endswith("3 findings: 3 errors, 0 warnings\n"))
        for code_name in ("hostname-mismatch", "missing-issuer", "not-yet-valid"):
            self.assertIn(code_name, out)

    def test_check_broken_example(self):
        code, out, err = invoke_cli("check", "examples/broken.pem", "--at", AT_TEXT)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(
            out,
            "examples/broken.pem:2: error parse-error: invalid base64 in certificate block\n"
            "1 finding: 1 error, 0 warnings\n",
        )
        code, out, err = invoke_cli("--json", "check", "examples/broken.pem", "--at", AT_TEXT)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        data = json.loads(out)
        self.assertEqual(data["certificates"], 0)
        self.assertEqual(data["findings"][0]["code"], "parse-error")
        self.assertEqual(data["summary"], {"errors": 1, "warnings": 0, "total": 1})
        self.assertEqual(data["chains"], [])

    def test_strict_commands_reject_broken_example(self):
        for command in ("inventory", "chain", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command, "examples/broken.pem", "--at", AT_TEXT)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn(
                    "certdiff: examples/broken.pem:2: invalid base64 in certificate block",
                    err,
                )
        code, out, err = invoke_cli(
            "diff", "examples/broken.pem", "examples/clean.pem", "--at", AT_TEXT
        )
        self.assertEqual((code, out), (2, ""))
        self.assertIn("examples/broken.pem:2:", err)
        code, out, err = invoke_cli(
            "diff", "examples/clean.pem", "examples/broken.pem", "--at", AT_TEXT
        )
        self.assertEqual((code, out), (2, ""))
        self.assertIn("examples/broken.pem:2:", err)

    def test_inventory_chain_stats_exit_zero_on_issues(self):
        for command in ("inventory", "chain", "stats"):
            with self.subTest(command=command):
                code, out, err = invoke_cli(command, "examples/issues.pem", "--at", AT_TEXT)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                self.assertTrue(out)

    def test_inventory_outputs(self):
        code, out, err = invoke_cli("inventory", "examples/ecdsa.pem", "--at", AT_TEXT)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Certificates: 2", out)
        self.assertIn("role: leaf, status: valid", out)
        self.assertIn("role: root CA, status: valid", out)
        json_proc = run_cli("inventory", "examples/ecdsa.pem", "--at", AT_TEXT, "--json")
        self.assertEqual(json_proc.returncode, 0)
        data = json.loads(json_proc.stdout)
        self.assertEqual(data["command"], "inventory")
        self.assertEqual(data["at"], AT_TEXT)
        self.assertEqual(len(data["certificates"]), 2)

    def test_chain_outputs(self):
        code, out, err = invoke_cli("chain", "examples/clean.pem", "--at", AT_TEXT)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Chain 1: leaf certificate 0 (CN=www.example.test, O=Certdiff Examples)", out)
        self.assertIn("complete: yes", out)
        self.assertIn("self-signature verified", out)
        code, out, err = invoke_cli("chain", "examples/missing.pem", "--at", AT_TEXT)
        self.assertEqual(code, 0)
        self.assertIn("complete: no", out)
        self.assertIn("issuer missing:", out)

    def test_stats_outputs(self):
        code, out, err = invoke_cli("stats", "examples/issues.pem", "--at", AT_TEXT)
        self.assertEqual((code, err), (0, ""))
        self.assertIn("Certificates: 4\n", out)
        self.assertIn("Signature algorithms: RSA-SHA1=1, RSA-SHA256=3\n", out)
        self.assertIn("Findings: 8 (5 errors, 3 warnings)\n", out)
        code, out, err = invoke_cli(
            "stats", "examples/issues.pem", "--at", AT_TEXT, "--hostname", "x"
        )
        self.assertEqual(code, 2)
        self.assertIn("unrecognized arguments", err)

    def test_stats_json(self):
        code, out, err = invoke_cli("stats", "examples/issues.pem", "--at", AT_TEXT, "--json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertEqual(data["command"], "stats")
        self.assertEqual(data["certificates"], 4)
        self.assertEqual(data["findings"], {"errors": 5, "warnings": 3, "total": 8})
        self.assertEqual(data["signature_algorithms"], {"RSA-SHA1": 1, "RSA-SHA256": 3})

    def test_json_flag_before_and_after_subcommand(self):
        outputs = []
        for args in (
            (
                "--json",
                "check",
                "examples/missing.pem",
                "--at",
                AT_TEXT,
                "--hostname",
                "www.example.test",
            ),
            (
                "check",
                "examples/missing.pem",
                "--at",
                AT_TEXT,
                "--hostname",
                "www.example.test",
                "--json",
            ),
            (
                "check",
                "--json",
                "examples/missing.pem",
                "--hostname",
                "www.example.test",
                "--at",
                AT_TEXT,
            ),
        ):
            code, out, err = invoke_cli(*args)
            self.assertEqual(code, 1)
            self.assertEqual(err, "")
            outputs.append(json.loads(out))
        self.assertEqual(outputs[0], outputs[1])
        self.assertEqual(outputs[0], outputs[2])
        self.assertEqual(
            list(outputs[0]),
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

    def test_at_flag_before_and_after(self):
        code1, out1, _ = invoke_cli("--at", "2026-12-18", "stats", "examples/clean.pem")
        code2, out2, _ = invoke_cli("stats", "examples/clean.pem", "--at", "2026-12-18T00:00:00Z")
        self.assertEqual((code1, code2), (0, 0))
        self.assertEqual(out1, out2)
        self.assertIn("Reference time: 2026-12-18T00:00:00Z\n", out1)

    def test_default_reference_time_is_current_utc(self):
        code, out, err = invoke_cli("stats", "examples/clean.pem", "--json")
        self.assertEqual((code, err), (0, ""))
        data = json.loads(out)
        self.assertRegex(data["at"], r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_time_changes_statuses(self):
        code, out, _ = invoke_cli("check", "examples/clean.pem", "--at", "2030-01-01")
        self.assertEqual(code, 1)
        self.assertIn("expired", out)
        code, out, _ = invoke_cli("check", "examples/clean.pem", "--at", "2025-01-01")
        self.assertEqual(code, 1)
        self.assertIn("not-yet-valid", out)

    def test_diff_identical_and_different(self):
        code, out, err = invoke_cli(
            "diff", "examples/clean.pem", "examples/clean.pem", "--at", AT_TEXT
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, "no differences (3 certificates)\n")
        code, out, err = invoke_cli(
            "diff", "examples/ecdsa.pem", "examples/clean.pem", "--at", AT_TEXT
        )
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertIn("Changes: 5", out)
        self.assertTrue(
            out.endswith(
                "+ added certificate 2: CN=Certdiff Test Root CA, O=Certdiff Examples (serial 1001)\n"
            )
        )
        code, out, err = invoke_cli(
            "--json", "diff", "examples/ecdsa.pem", "examples/clean.pem", "--at", AT_TEXT
        )
        self.assertEqual((code, err), (1, ""))
        data = json.loads(out)
        self.assertEqual(data["command"], "diff")
        self.assertEqual(data["at"], AT_TEXT)
        self.assertTrue(data["changed"])
        self.assertEqual(len(data["changes"]), 5)
        self.assertNotIn("bundle", data)

    def test_diff_changed_certificate(self):
        old = self.write(
            "old.pem",
            b.pem_bundle(
                b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Root"),), serial=5)
            ),
        )
        new = self.write(
            "new.pem",
            b.pem_bundle(
                b.make_cert_der(
                    subject=(("CN", "leaf.test"),),
                    issuer=(("CN", "Root"),),
                    serial=5,
                    not_after=b.utc(2029, 1, 1),
                )
            ),
        )
        code, out, err = invoke_cli("diff", old, new, "--at", AT_TEXT)
        self.assertEqual((code, err), (1, ""))
        self.assertIn("~ changed certificate 0 -> 0: CN=leaf.test (serial 5)", out)
        self.assertIn("    not_after: 2027-12-31T00:00:00Z -> 2029-01-01T00:00:00Z", out)

    def test_hostname_no_leaf_and_valid_wildcard(self):
        root = self.write(
            "root.pem",
            b.pem_bundle(
                b.make_cert_der(
                    subject=(("CN", "Root"),),
                    issuer=(("CN", "Root"),),
                    is_ca=True,
                    key_usage=("keyCertSign",),
                    san_dns=(),
                    include_san=False,
                )
            ),
        )
        code, out, err = invoke_cli("check", root, "--at", AT_TEXT, "--hostname", "root.test")
        self.assertEqual((code, err), (1, ""))
        self.assertIn("no-leaf", out)
        code, out, err = invoke_cli(
            "check", "examples/ecdsa.pem", "--at", AT_TEXT, "--hostname", "wild.example.test"
        )
        self.assertEqual(code, 1)
        self.assertIn("hostname-mismatch", out)
        code, out, err = invoke_cli(
            "check", "examples/ecdsa.pem", "--at", AT_TEXT, "--hostname", "a.b.wild.example.test"
        )
        self.assertEqual(code, 1)
        code, out, err = invoke_cli(
            "check",
            "examples/ecdsa.pem",
            "--at",
            AT_TEXT,
            "--hostname",
            "deep.api.wild.example.test",
        )
        self.assertEqual(code, 1)

    def test_json_is_valid_for_all_commands(self):
        for args in (
            ("--json", "inventory", "examples/clean.pem", "--at", AT_TEXT),
            ("--json", "chain", "examples/clean.pem", "--at", AT_TEXT),
            ("--json", "check", "examples/clean.pem", "--at", AT_TEXT),
            ("--json", "stats", "examples/clean.pem", "--at", AT_TEXT),
            ("--json", "diff", "examples/clean.pem", "examples/clean.pem", "--at", AT_TEXT),
        ):
            with self.subTest(args=args):
                code, out, err = invoke_cli(*args)
                self.assertEqual(code, 0, err)
                self.assertEqual(err, "")
                data = json.loads(out)
                self.assertEqual(data["tool"], "certdiff")
                self.assertEqual(data["version"], __version__)
                self.assertEqual(data["at"], AT_TEXT)
        self.assertTrue((EXAMPLES / "clean.pem").is_file())


if __name__ == "__main__":
    unittest.main()
