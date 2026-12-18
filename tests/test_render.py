"""Text and JSON rendering for every certdiff command."""

from __future__ import annotations

import json
import unittest

from certdiff.analyze import analyze_bundle, diff_bundles, parse_timestamp
from certdiff.model import (
    ChainLink,
    DiffChange,
    DiffField,
    DiffResult,
    Stats,
)
from certdiff.parser import parse_bundle
from certdiff.render import (
    _counts_text,
    _link_text,
    _role_text,
    _summary_dict,
    chain_to_dict,
    check_to_dict,
    diff_to_dict,
    inventory_to_dict,
    plural,
    render_chain,
    render_check,
    render_diff,
    render_inventory,
    render_stats,
    stats_to_dict,
)
from tests import builders as b
from tests.support import EXAMPLES

AT = parse_timestamp("2026-12-18T00:00:00Z")
BASE_KEYS = ["tool", "version", "command", "bundle", "at"]


def load(name):
    return parse_bundle(str(EXAMPLES / name))


class HelperTests(unittest.TestCase):
    def test_plural(self):
        self.assertEqual(plural(0, "finding"), "0 findings")
        self.assertEqual(plural(1, "finding"), "1 finding")
        self.assertEqual(plural(2, "error"), "2 errors")
        self.assertEqual(plural(3, "certificate"), "3 certificates")
        self.assertEqual(plural(1, "chain"), "1 chain")
        self.assertEqual(plural(2, "entry", "entries"), "2 entries")

    def test_role_text(self):
        self.assertEqual(_role_text("leaf"), "leaf")
        self.assertEqual(_role_text("intermediate"), "intermediate CA")
        self.assertEqual(_role_text("root"), "root CA")
        self.assertEqual(_role_text("other"), "other")

    def test_counts_text(self):
        self.assertEqual(_counts_text({}), "none")
        self.assertEqual(_counts_text({"RSA": 2, "EC": 1}), "EC=1, RSA=2")


class InventoryRenderTests(unittest.TestCase):
    def test_inventory_dict_shape(self):
        bundle = load("clean.pem")
        data = inventory_to_dict(bundle, AT)
        self.assertEqual(list(data)[:5], BASE_KEYS)
        self.assertEqual(data["tool"], "certdiff")
        self.assertEqual(data["version"], "0.1.0")
        self.assertEqual(data["command"], "inventory")
        self.assertEqual(data["at"], "2026-12-18T00:00:00Z")
        self.assertEqual(len(data["certificates"]), 3)
        first = data["certificates"][0]
        self.assertEqual(
            list(first),
            [
                "index",
                "line",
                "subject",
                "issuer",
                "serial",
                "version",
                "role",
                "status",
                "not_before",
                "not_after",
                "signature_algorithm",
                "public_key",
                "is_ca",
                "path_length",
                "key_usage",
                "extended_key_usage",
                "san_dns",
                "san_ips",
                "sha256",
                "extensions",
            ],
        )
        self.assertEqual(first["index"], 0)
        self.assertEqual(first["line"], 1)
        self.assertEqual(first["subject"], "CN=www.example.test, O=Certdiff Examples")
        self.assertEqual(first["issuer"], "CN=Certdiff Test Intermediate CA, O=Certdiff Examples")
        self.assertEqual(first["serial"], "1003")
        self.assertEqual(first["version"], 3)
        self.assertEqual(first["role"], "leaf")
        self.assertEqual(first["status"], "valid")
        self.assertEqual(first["public_key"], {"algorithm": "RSA", "bits": 2048, "curve": None})
        self.assertEqual(first["sha256"], bundle.certificates[0].fingerprint)
        self.assertEqual(
            first["extensions"][0],
            {
                "oid": "2.5.29.19",
                "name": "basicConstraints",
                "critical": True,
                "summary": "CA=false",
            },
        )
        root = data["certificates"][2]
        self.assertEqual(root["role"], "root")
        self.assertEqual(root["is_ca"], True)
        self.assertEqual(root["path_length"], 1)
        self.assertEqual(root["key_usage"], ["keyCertSign", "cRLSign"])
        self.assertEqual(root["extended_key_usage"], [])
        self.assertEqual(root["san_dns"], [])
        self.assertEqual(root["san_ips"], [])

    def test_inventory_text(self):
        bundle = load("ecdsa.pem")
        text = render_inventory(bundle, AT)
        self.assertTrue(text.startswith("Bundle: " + str(EXAMPLES / "ecdsa.pem") + "\n"))
        self.assertIn("Certificates: 2\n", text)
        self.assertIn("Reference time: 2026-12-18T00:00:00Z\n", text)
        self.assertIn("[0] line 1: CN=ec.example.test, O=Certdiff Examples\n", text)
        self.assertIn("    role: leaf, status: valid\n", text)
        self.assertIn("    serial: 4002, version: 3\n", text)
        self.assertIn("    validity: 2026-01-01T00:00:00Z to 2027-12-31T23:59:59Z\n", text)
        self.assertIn("    signature: ECDSA-SHA256\n", text)
        self.assertIn("    public key: EC P-256 (256 bits)\n", text)
        self.assertIn("subjectAltName(DNS:ec.example.test, DNS:*.wild.example.test)", text)
        self.assertIn("basicConstraints*(CA=false)", text)
        self.assertIn("    sha256: {}\n".format(bundle.certificates[0].fingerprint), text)
        self.assertIn("[1] line 14: CN=Certdiff EC Root CA, O=Certdiff Examples\n", text)
        self.assertIn("    role: root CA, status: valid\n", text)
        self.assertTrue(text.endswith("\n"))

    def test_inventory_without_extensions(self):
        der = b.make_cert_der(
            include_basic_constraints=False,
            key_usage=None,
            extended_key_usage=None,
            san_dns=(),
            include_san=False,
            include_ski=False,
            include_aki=False,
        )
        from certdiff.parser import parse_bundle_text

        bundle = parse_bundle_text(b.pem_for_der(der), "mem.pem")
        text = render_inventory(bundle, AT)
        self.assertIn("    extensions: (none)\n", text)
        data = inventory_to_dict(bundle, AT)
        self.assertEqual(data["certificates"][0]["extensions"], [])
        self.assertIsNone(data["certificates"][0]["key_usage"])


class ChainRenderTests(unittest.TestCase):
    def test_chain_dict_shape(self):
        analysis = analyze_bundle(load("clean.pem"), AT)
        data = chain_to_dict(analysis)
        self.assertEqual(list(data), BASE_KEYS + ["chains"])
        self.assertEqual(data["command"], "chain")
        self.assertEqual(len(data["chains"]), 1)
        chain = data["chains"][0]
        self.assertEqual(list(chain), ["leaf", "complete", "ordered", "certificates", "links"])
        self.assertEqual(chain["leaf"], 0)
        self.assertEqual(chain["certificates"], [0, 1, 2])
        self.assertTrue(chain["complete"])
        self.assertTrue(chain["ordered"])
        self.assertEqual(chain["links"][0]["child"], 0)
        self.assertEqual(chain["links"][0]["issuer"], 1)
        self.assertEqual(chain["links"][0]["status"], "ok")
        self.assertIn("verified with RSA PKCS#1 v1.5 (sha256)", chain["links"][0]["detail"])

    def test_chain_text_clean(self):
        analysis = analyze_bundle(load("clean.pem"), AT)
        text = render_chain(analysis)
        self.assertIn("Chains: 1\n", text)
        self.assertIn(
            "Chain 1: leaf certificate 0 (CN=www.example.test, O=Certdiff Examples)\n", text
        )
        self.assertIn("  complete: yes\n", text)
        self.assertIn("  bundle order: leaf first, root last\n", text)
        self.assertIn(
            "  [0] certificate 0 (CN=www.example.test, O=Certdiff Examples): leaf, valid\n", text
        )
        self.assertIn(
            "      signature verified by certificate 1 (CN=Certdiff Test Intermediate CA, "
            "O=Certdiff Examples)\n",
            text,
        )
        self.assertIn(
            "  [2] certificate 2 (CN=Certdiff Test Root CA, O=Certdiff Examples): root CA, valid\n",
            text,
        )
        self.assertIn("      self-signature verified\n", text)

    def test_chain_text_issues(self):
        analysis = analyze_bundle(load("issues.pem"), AT)
        text = render_chain(analysis)
        self.assertIn("Chains: 2\n", text)
        self.assertEqual(
            text.count("  bundle order: not leaf-first (issuer appears before subject)"), 2
        )
        self.assertIn(
            "  [0] certificate 2 (CN=expired.example.test, O=Certdiff Examples): leaf, expired\n",
            text,
        )
        self.assertIn(
            "  [0] certificate 3 (CN=soon.example.test, O=Certdiff Examples): leaf, expiring-soon\n",
            text,
        )
        self.assertIn(
            "  [1] certificate 1 (CN=Certdiff Legacy Intermediate, O=Certdiff Examples): intermediate CA, valid\n",
            text,
        )

    def test_link_text_variants(self):
        certs = [b_cert for b_cert in load("clean.pem").certificates]
        self.assertEqual(
            _link_text(ChainLink(0, None, "missing", "issuer X is not in the bundle"), certs),
            "issuer missing: issuer X is not in the bundle",
        )
        self.assertEqual(
            _link_text(ChainLink(0, 0, "loop", "issuer chain returns to certificate 0"), certs),
            "chain loop: issuer chain returns to certificate 0",
        )
        self.assertEqual(
            _link_text(ChainLink(0, 0, "invalid", "self-signature bad"), certs),
            "self-signature invalid: self-signature bad",
        )
        self.assertEqual(
            _link_text(ChainLink(0, 1, "invalid", "signature bad"), certs),
            "signature invalid: signature bad",
        )
        self.assertEqual(
            _link_text(ChainLink(0, 1, "unsupported", "not implemented"), certs),
            "signature unsupported: not implemented",
        )
        self.assertEqual(
            _link_text(ChainLink(0, 0, "ok", "verified"), certs),
            "self-signature verified",
        )
        self.assertEqual(
            _link_text(ChainLink(0, 1, "ok", "verified"), certs),
            "signature verified by certificate 1 (CN=Certdiff Test Intermediate CA, O=Certdiff Examples)",
        )

    def test_chain_text_states_for_missing_and_loop(self):
        analysis = analyze_bundle(load("missing.pem"), AT)
        text = render_chain(analysis)
        self.assertIn("  complete: no\n", text)
        self.assertIn(
            "      issuer missing: issuer CN=Certdiff Legacy Root, O=Certdiff Examples is not in the bundle\n",
            text,
        )

    def test_chain_text_for_unsupported_and_invalid(self):
        self_ca = b.make_cert_der(
            subject=(("CN", "Self"),),
            issuer=(("CN", "Self"),),
            is_ca=True,
            key_usage=("keyCertSign",),
            sig_alg="ed25519",
            key_alg="ed25519",
            san_dns=(),
            include_san=False,
        )
        from certdiff.parser import parse_bundle_text

        bundle = parse_bundle_text(b.pem_for_der(self_ca), "mem.pem")
        text = render_chain(analyze_bundle(bundle, AT))
        self.assertIn("      signature unsupported:", text)
        broken = render_chain(analyze_bundle(load("missing.pem"), AT))
        self.assertNotIn("signature unsupported", broken)


class CheckRenderTests(unittest.TestCase):
    def test_check_dict_shape(self):
        analysis = analyze_bundle(load("missing.pem"), AT, hostname="www.example.test")
        data = check_to_dict(analysis)
        self.assertEqual(
            list(data),
            BASE_KEYS + ["hostname", "certificates", "chains", "findings", "summary"],
        )
        self.assertEqual(data["command"], "check")
        self.assertEqual(data["hostname"], "www.example.test")
        self.assertEqual(data["certificates"], 1)
        self.assertEqual(data["summary"], {"errors": 3, "warnings": 0, "total": 3})
        self.assertEqual(list(data["findings"][0]), ["line", "severity", "code", "message"])
        self.assertEqual(
            [finding["code"] for finding in data["findings"]],
            ["hostname-mismatch", "missing-issuer", "not-yet-valid"],
        )
        self.assertEqual(data["chains"][0]["certificates"], [0])

    def test_check_json_roundtrip(self):
        analysis = analyze_bundle(load("clean.pem"), AT, hostname="www.example.test")
        data = check_to_dict(analysis)
        json.dumps(data)
        self.assertEqual(data["hostname"], "www.example.test")
        self.assertEqual(data["findings"], [])
        self.assertEqual(data["summary"], {"errors": 0, "warnings": 0, "total": 0})
        no_hostname = check_to_dict(analyze_bundle(load("clean.pem"), AT))
        self.assertIsNone(no_hostname["hostname"])

    def test_render_check_clean(self):
        analysis = analyze_bundle(load("clean.pem"), AT, hostname="www.example.test")
        self.assertEqual(render_check(analysis), "no findings (3 certificates, 1 chain)\n")
        ecdsa = analyze_bundle(load("ecdsa.pem"), AT, hostname="api.wild.example.test")
        self.assertEqual(render_check(ecdsa), "no findings (2 certificates, 1 chain)\n")

    def test_render_check_findings(self):
        analysis = analyze_bundle(load("missing.pem"), AT, hostname="www.example.test")
        text = render_check(analysis)
        lines = text.splitlines()
        self.assertEqual(len(lines), 4)
        path = str(EXAMPLES / "missing.pem")
        self.assertEqual(
            lines[0],
            "{}:1: error hostname-mismatch: hostname 'www.example.test' is not covered by any "
            "leaf certificate (leaves checked: notyet.example.test)".format(path),
        )
        self.assertEqual(
            lines[1],
            "{}:1: error missing-issuer: certificate 0 (CN=notyet.example.test, "
            "O=Certdiff Examples) has issuer CN=Certdiff Legacy Root, O=Certdiff Examples "
            "which is not in the bundle".format(path),
        )
        self.assertEqual(
            lines[2],
            "{}:1: error not-yet-valid: certificate is not valid until 2027-01-01T00:00:00Z "
            "(14 days after the reference time)".format(path),
        )
        self.assertEqual(lines[3], "3 findings: 3 errors, 0 warnings")
        self.assertTrue(text.endswith("\n"))

    def test_render_check_broken(self):
        analysis = analyze_bundle(load("broken.pem"), AT)
        self.assertEqual(
            render_check(analysis),
            "{}:2: error parse-error: invalid base64 in certificate block\n"
            "1 finding: 1 error, 0 warnings\n".format(EXAMPLES / "broken.pem"),
        )

    def test_summary_dict(self):
        analysis = analyze_bundle(load("issues.pem"), AT)
        self.assertEqual(_summary_dict(analysis), {"errors": 5, "warnings": 3, "total": 8})

    def test_render_check_warnings_pluralization(self):
        # A synthetic certificate that only triggers a weak-key warning.
        from certdiff.parser import parse_bundle_text

        der = b.make_cert_der(
            subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing"),), rsa_bits=1024
        )
        bundle = parse_bundle_text(b.pem_for_der(der), "mem.pem")
        text = render_check(analyze_bundle(bundle, AT))
        self.assertIn("error missing-issuer:", text)
        self.assertTrue(text.endswith("2 findings: 1 error, 1 warning\n"))


class StatsRenderTests(unittest.TestCase):
    def test_stats_dict_shape(self):
        analysis = analyze_bundle(load("issues.pem"), AT, hostname="www.example.test")
        data = stats_to_dict(analysis)
        self.assertEqual(
            list(data),
            BASE_KEYS
            + [
                "certificates",
                "leaves",
                "intermediates",
                "roots",
                "expired",
                "expiring_soon",
                "not_yet_valid",
                "invalid_validity",
                "valid",
                "chains",
                "signature_algorithms",
                "key_algorithms",
                "earliest_expiry",
                "findings",
            ],
        )
        self.assertEqual(data["command"], "stats")
        self.assertEqual(data["certificates"], 4)
        self.assertEqual(data["leaves"], 2)
        self.assertEqual(data["intermediates"], 1)
        self.assertEqual(data["roots"], 1)
        self.assertEqual(data["expired"], 1)
        self.assertEqual(data["expiring_soon"], 1)
        self.assertEqual(data["valid"], 2)
        self.assertEqual(data["chains"], 2)
        self.assertEqual(data["signature_algorithms"], {"RSA-SHA1": 1, "RSA-SHA256": 3})
        self.assertEqual(data["key_algorithms"], {"RSA": 4})
        self.assertEqual(data["earliest_expiry"], "2026-12-01T00:00:00Z")
        self.assertEqual(data["findings"], {"errors": 6, "warnings": 3, "total": 9})
        self.assertEqual(data["at"], "2026-12-18T00:00:00Z")

    def test_render_stats_issues(self):
        analysis = analyze_bundle(load("issues.pem"), AT, hostname="www.example.test")
        text = render_stats(analysis)
        self.assertEqual(
            text.splitlines(),
            [
                "Bundle stats: {}".format(EXAMPLES / "issues.pem"),
                "Reference time: 2026-12-18T00:00:00Z",
                "Certificates: 4",
                "Leaves: 2",
                "Intermediates: 1",
                "Roots: 1",
                "Expired: 1",
                "Expiring soon: 1",
                "Not yet valid: 0",
                "Invalid validity: 0",
                "Valid: 2",
                "Chains: 2",
                "Signature algorithms: RSA-SHA1=1, RSA-SHA256=3",
                "Key algorithms: RSA=4",
                "Earliest expiry: 2026-12-01T00:00:00Z",
                "Findings: 9 (6 errors, 3 warnings)",
            ],
        )
        self.assertTrue(text.endswith("\n"))

    def test_render_stats_without_hostname(self):
        analysis = analyze_bundle(load("issues.pem"), AT)
        self.assertTrue(render_stats(analysis).endswith("Findings: 8 (5 errors, 3 warnings)\n"))

    def test_stats_dict_empty_earliest_expiry_helper(self):
        # Defensive path: an analysis with no certificates would report none.
        from certdiff.render import _stats_dict_from

        stats = Stats(
            bundle="x.pem",
            certificates=0,
            leaves=0,
            intermediates=0,
            roots=0,
            expired=0,
            expiring_soon=0,
            not_yet_valid=0,
            invalid_validity=0,
            valid=0,
            chains=0,
            signature_algorithms={},
            key_algorithms={},
            errors=0,
            warnings=0,
            findings=0,
            earliest_expiry=None,
        )
        self.assertIsNone(_stats_dict_from(stats)["earliest_expiry"])


class DiffRenderTests(unittest.TestCase):
    def test_diff_dict_identical(self):
        bundle = load("clean.pem")
        result = diff_bundles(bundle, bundle)
        data = diff_to_dict(result, AT)
        self.assertEqual(
            list(data),
            ["tool", "version", "command", "at", "old", "new"]
            + ["old_certificates", "new_certificates", "changed", "changes"],
        )
        self.assertEqual(data["command"], "diff")
        self.assertEqual(data["at"], "2026-12-18T00:00:00Z")
        self.assertEqual(data["changed"], False)
        self.assertEqual(data["changes"], [])
        self.assertEqual(data["old_certificates"], 3)

    def test_render_diff_identical(self):
        bundle = load("clean.pem")
        self.assertEqual(
            render_diff(diff_bundles(bundle, bundle)), "no differences (3 certificates)\n"
        )

    def test_render_diff_added_removed_changed(self):
        result = DiffResult(
            old_path="old.pem",
            new_path="new.pem",
            old_count=2,
            new_count=2,
            changes=(
                DiffChange("removed", "CN=gone", "1", 0, None),
                DiffChange("added", "CN=new", "2", None, 1),
                DiffChange(
                    "changed",
                    "CN=leaf",
                    "3",
                    1,
                    0,
                    (
                        DiffField("not_after", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z"),
                        DiffField("fingerprint", "aa", "bb"),
                    ),
                ),
            ),
        )
        text = render_diff(result)
        self.assertEqual(
            text.splitlines(),
            [
                "Diff: old.pem -> new.pem",
                "Certificates: 2 -> 2",
                "Changes: 3",
                "",
                "- removed certificate 0: CN=gone (serial 1)",
                "+ added certificate 1: CN=new (serial 2)",
                "~ changed certificate 1 -> 0: CN=leaf (serial 3)",
                "    not_after: 2027-01-01T00:00:00Z -> 2028-01-01T00:00:00Z",
                "    fingerprint: aa -> bb",
            ],
        )
        data = diff_to_dict(result, AT)
        self.assertTrue(data["changed"])
        self.assertEqual(
            data["changes"][2],
            {
                "kind": "changed",
                "subject": "CN=leaf",
                "serial": "3",
                "old_index": 1,
                "new_index": 0,
                "fields": [
                    {
                        "field": "not_after",
                        "old": "2027-01-01T00:00:00Z",
                        "new": "2028-01-01T00:00:00Z",
                    },
                    {"field": "fingerprint", "old": "aa", "new": "bb"},
                ],
            },
        )

    def test_diff_text_ecdsa_to_clean(self):
        result = diff_bundles(load("ecdsa.pem"), load("clean.pem"))
        text = render_diff(result)
        self.assertEqual(len(text.splitlines()), 9)
        self.assertIn(
            "- removed certificate 0: CN=ec.example.test, O=Certdiff Examples (serial 4002)", text
        )
        self.assertIn(
            "+ added certificate 2: CN=Certdiff Test Root CA, O=Certdiff Examples (serial 1001)",
            text,
        )
        self.assertTrue(
            text.startswith(
                "Diff: {} -> {}\n".format(EXAMPLES / "ecdsa.pem", EXAMPLES / "clean.pem")
            )
        )


class JsonSerializationTests(unittest.TestCase):
    def test_every_renderer_outputs_json_serializable_data(self):
        clean = load("clean.pem")
        ecdsa = load("ecdsa.pem")
        analysis = analyze_bundle(clean, AT, hostname="www.example.test")
        payloads = [
            inventory_to_dict(clean, AT),
            chain_to_dict(analysis),
            check_to_dict(analysis),
            stats_to_dict(analysis),
            diff_to_dict(diff_bundles(ecdsa, clean), AT),
        ]
        for payload in payloads:
            with self.subTest(command=payload["command"]):
                encoded = json.dumps(payload)
                self.assertEqual(json.loads(encoded), payload)
                for key in ("tool", "version", "command", "at"):
                    self.assertIn(key, payload)
                if payload["command"] != "diff":
                    self.assertIn("bundle", payload)
        self.assertEqual(
            [payload["command"] for payload in payloads],
            ["inventory", "chain", "check", "stats", "diff"],
        )


if __name__ == "__main__":
    unittest.main()
