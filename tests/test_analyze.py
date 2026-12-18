"""Expiry windows, chain building, findings, hostname matching, stats and diffing."""

from __future__ import annotations

import unittest
from datetime import timedelta, timezone

from certdiff.analyze import (
    EXPIRY_WARNING_DAYS,
    analyze_bundle,
    build_chains,
    diff_bundles,
    expiry_status,
    format_time,
    inventory_entries,
    matches_hostname,
    normalize_hostname,
    now_utc,
    parse_timestamp,
    stats_for,
)
from certdiff.errors import InputError
from certdiff.parser import parse_bundle, parse_bundle_text, parse_certificate
from tests import builders as b
from tests.support import EXAMPLES, TempDirTestCase

AT = b.utc(2026, 12, 18)


def cert(**options):
    options.setdefault("not_before", b.utc(2026, 1, 1))
    options.setdefault("not_after", b.utc(2027, 12, 31))
    return parse_certificate(b.make_cert_der(**options), 0, 1)


def bundle_of(*ders):
    return parse_bundle_text(b.pem_bundle(*ders), "mem.pem")


def codes(findings):
    return sorted(finding.code for finding in findings)


class TimeTests(unittest.TestCase):
    def test_parse_timestamp_forms(self):
        self.assertEqual(parse_timestamp("2026-12-18"), b.utc(2026, 12, 18))
        self.assertEqual(parse_timestamp(" 2026-12-18T01:02:03Z "), b.utc(2026, 12, 18, 1, 2, 3))
        self.assertEqual(parse_timestamp("2026-12-18T00:00:00Z").tzinfo, timezone.utc)
        for bad in (
            "",
            "2026-12-18T00:00:00",
            "2026-12-18 00:00:00Z",
            "2026-13-01",
            "2026-02-30",
            "2026-12-18T25:00:00Z",
            "2026-1-1",
            "tomorrow",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(InputError) as ctx:
                    parse_timestamp(bad)
                self.assertIn("invalid --at timestamp", str(ctx.exception))

    def test_format_time_and_now(self):
        value = b.utc(2026, 1, 2, 3, 4, 5)
        self.assertEqual(format_time(value), "2026-01-02T03:04:05Z")
        self.assertEqual(
            format_time(value.astimezone(timezone(timedelta(hours=2)))), "2026-01-02T03:04:05Z"
        )
        now = now_utc()
        self.assertEqual(now.tzinfo, timezone.utc)
        self.assertEqual(now.microsecond, 0)


class ExpiryTests(unittest.TestCase):
    def test_invalid_validity(self):
        c = cert(not_before=b.utc(2027, 1, 1), not_after=b.utc(2027, 1, 1))
        status, finding = expiry_status(c, AT)
        self.assertEqual(status, "invalid-validity")
        self.assertEqual(finding.code, "invalid-validity")
        self.assertEqual(finding.severity, "error")
        reversed_c = cert(not_before=b.utc(2027, 1, 2), not_after=b.utc(2027, 1, 1))
        self.assertEqual(expiry_status(reversed_c, AT)[0], "invalid-validity")

    def test_not_yet_valid_and_boundary(self):
        c = cert(not_before=b.utc(2027, 1, 1), not_after=b.utc(2028, 1, 1))
        status, finding = expiry_status(c, AT)
        self.assertEqual(status, "not-yet-valid")
        self.assertEqual(finding.code, "not-yet-valid")
        self.assertIn("14 days after", finding.message)
        self.assertEqual(expiry_status(c, b.utc(2027, 1, 1))[0], "valid")
        one_second_before = b.utc(2026, 12, 31, 23, 59, 59)
        self.assertEqual(expiry_status(c, one_second_before)[0], "not-yet-valid")

    def test_expired_and_boundary(self):
        c = cert(not_before=b.utc(2026, 1, 1), not_after=b.utc(2026, 12, 1))
        status, finding = expiry_status(c, AT)
        self.assertEqual(status, "expired")
        self.assertEqual(finding.severity, "error")
        self.assertIn("17 days ago", finding.message)
        self.assertEqual(expiry_status(c, b.utc(2026, 12, 1, 0, 0, 1))[0], "expired")
        self.assertEqual(expiry_status(c, b.utc(2026, 12, 1))[0], "expiring-soon")
        self.assertEqual(
            expiry_status(
                cert(not_before=b.utc(2026, 1, 1), not_after=b.utc(2026, 1, 1, 0, 0, 1)),
                b.utc(2026, 1, 1),
            )[0],
            "expiring-soon",
        )

    def test_expiry_warning_window_inclusive(self):
        self.assertEqual(EXPIRY_WARNING_DAYS, 30)
        after = b.utc(2027, 2, 1)
        before_window = after - timedelta(days=30, seconds=1)
        at_edge = after - timedelta(days=30)
        c = cert(not_before=b.utc(2026, 1, 1), not_after=after)
        self.assertEqual(expiry_status(c, before_window), ("valid", None))
        status, finding = expiry_status(c, at_edge)
        self.assertEqual(status, "expiring-soon")
        self.assertEqual(finding.severity, "warning")
        self.assertIn("30 days left", finding.message)
        status, finding = expiry_status(c, after - timedelta(hours=12))
        self.assertEqual(status, "expiring-soon")
        self.assertIn("less than a day", finding.message)
        status, finding = expiry_status(c, after - timedelta(days=1, hours=1))
        self.assertIn("1 day left", finding.message)

    def test_changing_reference_time(self):
        c = cert(not_before=b.utc(2026, 1, 1), not_after=b.utc(2027, 12, 31))
        self.assertEqual(expiry_status(c, b.utc(2025, 1, 1))[0], "not-yet-valid")
        self.assertEqual(expiry_status(c, b.utc(2026, 6, 1))[0], "valid")
        self.assertEqual(expiry_status(c, b.utc(2027, 12, 15))[0], "expiring-soon")
        self.assertEqual(expiry_status(c, b.utc(2028, 1, 1))[0], "expired")

    def test_relative_time_in_findings(self):
        c = cert(not_before=b.utc(2020, 1, 1), not_after=b.utc(2024, 1, 1))
        finding = expiry_status(c, b.utc(2024, 1, 2))[1]
        self.assertIn("1 day ago", finding.message)
        c2 = cert(not_before=b.utc(2020, 1, 1), not_after=b.utc(2024, 1, 1, 1))
        finding2 = expiry_status(c2, b.utc(2024, 1, 2))[1]
        self.assertIn("less than a day ago", finding2.message)
        c3 = cert(not_before=b.utc(2030, 1, 2), not_after=b.utc(2032, 1, 1))
        finding3 = expiry_status(c3, b.utc(2030, 1, 1))[1]
        self.assertIn("1 day after", finding3.message)


class HostnameTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(normalize_hostname(" Example.TEST. "), "example.test")
        self.assertEqual(normalize_hostname("example.test.."), "example.test.")
        self.assertEqual(normalize_hostname(""), "")

    def test_exact_dns_san(self):
        c = cert(san_dns=("www.example.test", "api.example.test"), subject=(("CN", "ignored"),))
        self.assertTrue(matches_hostname(c, "www.example.test"))
        self.assertTrue(matches_hostname(c, "WWW.EXAMPLE.TEST."))
        self.assertFalse(matches_hostname(c, "ignored"))
        self.assertFalse(matches_hostname(c, "sub.www.example.test"))
        self.assertFalse(matches_hostname(c, ""))

    def test_wildcard_rules(self):
        c = cert(san_dns=("*.wild.example.test",))
        self.assertTrue(matches_hostname(c, "api.wild.example.test"))
        self.assertTrue(matches_hostname(c, "API.WILD.EXAMPLE.TEST."))
        self.assertFalse(matches_hostname(c, "wild.example.test"))
        self.assertFalse(matches_hostname(c, "a.b.wild.example.test"))
        self.assertFalse(matches_hostname(c, ".wild.example.test"))
        self.assertFalse(matches_hostname(c, "api.wild.example.test.evil"))
        for pattern in (
            "*",
            "a*.example.test",
            "*.example.*",
            "*.",
            "*.*.example.test",
            "api.*.test",
        ):
            with self.subTest(pattern=pattern):
                certs = cert(san_dns=(pattern,))
                self.assertFalse(matches_hostname(certs, "api.example.test"))

    def test_cn_fallback_only_without_san(self):
        fallback = cert(
            subject=(("CN", "cn.example.test"),),
            san_dns=(),
            include_san=False,
        )
        self.assertFalse(fallback.has_san)
        self.assertTrue(matches_hostname(fallback, "cn.example.test"))
        self.assertTrue(matches_hostname(fallback, "CN.EXAMPLE.TEST."))
        self.assertFalse(matches_hostname(fallback, "other.example.test"))
        with_san = cert(
            subject=(("CN", "cn.example.test"),),
            san_dns=("san.example.test",),
        )
        self.assertFalse(matches_hostname(with_san, "cn.example.test"))
        self.assertTrue(matches_hostname(with_san, "san.example.test"))
        ip_only_san = cert(
            subject=(("CN", "cn.example.test"),),
            san_dns=(),
            san_ips=("192.0.2.1",),
            include_san=True,
        )
        self.assertTrue(ip_only_san.has_san)
        self.assertFalse(matches_hostname(ip_only_san, "cn.example.test"))
        self.assertTrue(matches_hostname(ip_only_san, "192.0.2.1"))
        empty_cn = cert(subject=(("O", "No CN"),), san_dns=(), include_san=False)
        self.assertFalse(matches_hostname(empty_cn, "no-cn.test"))

    def test_ip_literals_use_san_ip_only(self):
        c = cert(
            subject=(("CN", "192.0.2.10"),),
            san_dns=("192.0.2.10",),
            san_ips=("192.0.2.10", "2001:db8::1"),
        )
        self.assertTrue(matches_hostname(c, "192.0.2.10"))
        self.assertTrue(matches_hostname(c, "2001:db8:0:0::1"))
        self.assertTrue(matches_hostname(c, "2001:DB8::1"))
        self.assertFalse(matches_hostname(c, "192.0.2.11"))
        dns_only = cert(san_dns=("192.0.2.10",), san_ips=())
        self.assertFalse(matches_hostname(dns_only, "192.0.2.10"))
        cn_only = cert(subject=(("CN", "192.0.2.10"),), san_dns=(), san_ips=(), include_san=False)
        self.assertFalse(matches_hostname(cn_only, "192.0.2.10"))

    def test_multiple_common_names(self):
        # Only possible with multi-valued RDNs in this builder layout.
        from certdiff.asn1 import parse_der_exact
        from certdiff.parser import parse_name

        name = b.seq(
            b.set_of(
                b.seq(b.oid("2.5.4.3"), b.utf8("one.example.test")),
                b.seq(b.oid("2.5.4.3"), b.utf8("two.example.test")),
            )
        )
        parsed = parse_name(parse_der_exact(name))
        self.assertEqual(parsed.common_names(), ["one.example.test", "two.example.test"])


class ChainTests(TempDirTestCase):
    def test_clean_example_chain(self):
        bundle = parse_bundle(str(EXAMPLES / "clean.pem"))
        chains = build_chains(bundle.certificates)
        self.assertEqual(len(chains), 1)
        chain = chains[0]
        self.assertEqual(chain.leaf, 0)
        self.assertEqual(chain.certificates, (0, 1, 2))
        self.assertTrue(chain.complete)
        self.assertTrue(chain.ordered)
        self.assertEqual([link.status for link in chain.links], ["ok", "ok", "ok"])
        self.assertEqual(chain.links[-1].issuer, 2)

    def test_synthetic_chain_without_verification(self):
        leaf = b.make_cert_der(
            subject=(("CN", "leaf.test"),), issuer=(("CN", "Root"),), not_after=b.utc(2028, 1, 1)
        )
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=1,
            key_usage=("keyCertSign", "cRLSign"),
            san_dns=(),
            include_san=False,
            not_after=b.utc(2036, 1, 1),
        )
        bundle = bundle_of(leaf, root)
        analysis = analyze_bundle(bundle, AT)
        self.assertEqual(len(analysis.chains), 1)
        chain = analysis.chains[0]
        self.assertTrue(chain.complete)
        self.assertEqual(chain.certificates, (0, 1))
        # Placeholder signatures do not verify against the synthetic key.
        self.assertEqual(chain.links[0].status, "invalid")
        self.assertEqual(chain.links[1].status, "invalid")
        self.assertEqual(codes(analysis.findings), ["invalid-signature", "invalid-signature"])
        self.assertTrue(chain.ordered)

    def test_chain_order_finding_with_root_first(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Root"),))
        bundle = bundle_of(root, leaf)
        analysis = analyze_bundle(bundle, AT)
        chain = analysis.chains[0]
        self.assertEqual(chain.certificates, (1, 0))
        self.assertFalse(chain.ordered)
        order_findings = [f for f in analysis.findings if f.code == "chain-order"]
        self.assertEqual(len(order_findings), 1)
        self.assertEqual(order_findings[0].line, 1 + len(b.pem_for_der(root).splitlines()))

    def test_leaf_first_root_last_ordered(self):
        analysis = analyze_bundle(parse_bundle(str(EXAMPLES / "clean.pem")), AT)
        self.assertTrue(analysis.chains[0].ordered)
        self.assertEqual([f for f in analysis.findings if f.code == "chain-order"], [])

    def test_missing_issuer(self):
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing CA"),))
        analysis = analyze_bundle(bundle_of(leaf), AT)
        chain = analysis.chains[0]
        self.assertFalse(chain.complete)
        self.assertEqual(chain.links[0].status, "missing")
        self.assertIsNone(chain.links[0].issuer)
        self.assertIn("missing-issuer", codes(analysis.findings))
        self.assertIn("Missing CA", chain.links[0].detail)

    def test_chain_loop(self):
        first = b.make_cert_der(
            subject=(("CN", "A"),),
            issuer=(("CN", "B"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        second = b.make_cert_der(
            subject=(("CN", "B"),),
            issuer=(("CN", "A"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        bundle = bundle_of(first, second)
        analysis = analyze_bundle(bundle, AT)
        self.assertEqual(len(analysis.chains), 2)
        for chain in analysis.chains:
            self.assertFalse(chain.complete)
            self.assertEqual(chain.links[-1].status, "loop")
        self.assertIn("chain-loop", codes(analysis.findings))
        self.assertEqual(codes(analysis.findings).count("chain-loop"), 2)

    def test_self_issued_ends_chain_even_when_invalid(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            key_usage=("keyCertSign",),
            san_dns=(),
            include_san=False,
        )
        analysis = analyze_bundle(bundle_of(root), AT)
        chain = analysis.chains[0]
        self.assertTrue(chain.complete)
        self.assertEqual(chain.certificates, (0,))
        self.assertEqual(chain.links[0].status, "invalid")
        self.assertEqual(codes(analysis.findings), ["invalid-signature"])
        self.assertIn("self-signature", analysis.findings[0].message)

    def test_issuer_not_ca_and_missing_key_cert_sign(self):
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Child CA"),))
        child = b.make_cert_der(
            subject=(("CN", "Child CA"),),
            issuer=(("CN", "Issuer"),),
            is_ca=True,
            key_usage=("keyCertSign",),
            san_dns=(),
            include_san=False,
        )
        issuer = b.make_cert_der(
            subject=(("CN", "Issuer"),),
            issuer=(("CN", "Elsewhere"),),
            is_ca=False,
            key_usage=("digitalSignature",),
            san_dns=(),
            include_san=False,
        )
        analysis = analyze_bundle(bundle_of(leaf, child, issuer), AT)
        issuer_findings = [f for f in analysis.findings if f.code == "issuer-not-ca"]
        self.assertTrue(any("CA=true" in f.message for f in issuer_findings))
        ca_without_usage = b.make_cert_der(
            subject=(("CN", "NoUsage"),),
            issuer=(("CN", "Other"),),
            is_ca=True,
            key_usage=("digitalSignature",),
            san_dns=(),
            include_san=False,
        )
        child2 = b.make_cert_der(
            subject=(("CN", "leaf2.test"),),
            issuer=(("CN", "NoUsage"),),
        )
        analysis2 = analyze_bundle(bundle_of(child2, ca_without_usage), AT)
        usage_findings = [f for f in analysis2.findings if f.code == "issuer-not-ca"]
        self.assertEqual(len(usage_findings), 1)
        self.assertIn("keyCertSign", usage_findings[0].message)

    def test_path_length_constraint(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=0,
            san_dns=(),
            include_san=False,
        )
        intermediate = b.make_cert_der(
            subject=(("CN", "Int"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=0,
            san_dns=(),
            include_san=False,
        )
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Int"),))
        analysis = analyze_bundle(bundle_of(leaf, intermediate, root), AT)
        path_findings = [f for f in analysis.findings if f.code == "path-length"]
        self.assertEqual(len(path_findings), 1)
        root_line = (
            1
            + len(b.pem_for_der(leaf).splitlines())
            + len(b.pem_for_der(intermediate).splitlines())
        )
        self.assertEqual(path_findings[0].line, root_line)
        self.assertIn("pathLenConstraint 0", path_findings[0].message)
        allowed_root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=1,
            san_dns=(),
            include_san=False,
        )
        analysis2 = analyze_bundle(bundle_of(leaf, intermediate, allowed_root), AT)
        self.assertNotIn("path-length", codes(analysis2.findings))

    def test_intermediate_pathlen_checked_below_only(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=2,
            san_dns=(),
            include_san=False,
        )
        intermediate = b.make_cert_der(
            subject=(("CN", "Int2"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=1,
            san_dns=(),
            include_san=False,
        )
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Int2"),))
        analysis = analyze_bundle(bundle_of(leaf, intermediate, root), AT)
        self.assertNotIn("path-length", codes(analysis.findings))

    def test_duplicate_certificate(self):
        der = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing"),))
        analysis = analyze_bundle(bundle_of(der, der), AT)
        duplicates = [f for f in analysis.findings if f.code == "duplicate-certificate"]
        self.assertEqual(len(duplicates), 1)
        self.assertEqual(duplicates[0].severity, "warning")
        self.assertIn("certificate 0", duplicates[0].message)
        self.assertIn("SHA-256", duplicates[0].message)

    def test_algorithm_mismatch(self):
        c = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            issuer=(("CN", "Missing"),),
            sig_alg="rsa-sha256",
            tbs_sig_alg="rsa-sha1",
        )
        analysis = analyze_bundle(bundle_of(c), AT)
        self.assertIn("algorithm-mismatch", codes(analysis.findings))
        mismatch = [f for f in analysis.findings if f.code == "algorithm-mismatch"][0]
        self.assertEqual(mismatch.severity, "error")
        self.assertIn("RSA-SHA1", mismatch.message)

    def test_weak_signature_and_key(self):
        cases = [
            ("rsa-md2", "error", "MD2"),
            ("rsa-md5", "error", "MD5"),
            ("rsa-sha1", "warning", "SHA-1"),
        ]
        for sig_alg, severity, label in cases:
            with self.subTest(sig_alg=sig_alg):
                c = b.make_cert_der(
                    subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing"),), sig_alg=sig_alg
                )
                analysis = analyze_bundle(bundle_of(c), AT)
                weak = [f for f in analysis.findings if f.code == "weak-signature"][0]
                self.assertEqual(weak.severity, severity)
                self.assertIn(label, weak.message)
        strong = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing"),))
        self.assertNotIn("weak-signature", codes(analyze_bundle(bundle_of(strong), AT).findings))
        small = b.make_cert_der(
            subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing"),), rsa_bits=1024
        )
        weak_key = [
            f for f in analyze_bundle(bundle_of(small), AT).findings if f.code == "weak-key"
        ][0]
        self.assertEqual(weak_key.severity, "warning")
        self.assertIn("1024 bits", weak_key.message)
        ec = b.make_cert_der(
            subject=(("CN", "leaf.test"),), issuer=(("CN", "Missing"),), key_alg="ec", curve="P-256"
        )
        self.assertNotIn("weak-key", codes(analyze_bundle(bundle_of(ec), AT).findings))

    def test_unsupported_signature(self):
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
        analysis = analyze_bundle(bundle_of(self_ca), AT)
        self.assertEqual(codes(analysis.findings), ["unsupported-signature"])
        self.assertEqual(analysis.findings[0].severity, "warning")
        self.assertIn("EdDSA", analysis.findings[0].message)

    def test_rootless_bundle_starts_from_unreferenced_ca(self):
        ca = b.make_cert_der(
            subject=(("CN", "Int"),),
            issuer=(("CN", "Missing Root"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        analysis = analyze_bundle(bundle_of(ca), AT)
        self.assertEqual(len(analysis.chains), 1)
        self.assertEqual(analysis.chains[0].leaf, 0)
        self.assertFalse(analysis.chains[0].complete)
        self.assertIn("missing-issuer", codes(analysis.findings))

    def test_all_ca_bundle_without_self_issued_starts_everywhere(self):
        first = b.make_cert_der(
            subject=(("CN", "A"),),
            issuer=(("CN", "B"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        second = b.make_cert_der(
            subject=(("CN", "B"),),
            issuer=(("CN", "A"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        chains = build_chains(bundle_of(first, second).certificates)
        self.assertEqual([chain.leaf for chain in chains], [0, 1])

    def test_hostname_findings(self):
        leaf = b.make_cert_der(
            subject=(("CN", "one.test"),),
            issuer=(("CN", "Missing"),),
            san_dns=("one.test",),
            not_after=b.utc(2028, 1, 1),
        )
        other = b.make_cert_der(
            subject=(("CN", "two.test"),),
            issuer=(("CN", "Missing"),),
            san_dns=("two.test",),
            not_after=b.utc(2028, 1, 1),
        )
        bundle = bundle_of(leaf, other)
        ok = analyze_bundle(bundle, AT, hostname="two.test")
        self.assertNotIn("hostname-mismatch", codes(ok.findings))
        bad = analyze_bundle(bundle, AT, hostname="three.test")
        mismatch = [f for f in bad.findings if f.code == "hostname-mismatch"]
        self.assertEqual(len(mismatch), 1)
        self.assertEqual(mismatch[0].severity, "error")
        self.assertEqual(mismatch[0].line, bundle.certificates[0].line)
        self.assertIn("one.test", mismatch[0].message)
        self.assertIn("two.test", mismatch[0].message)
        # Whitespace-only hostname is rejected.
        with self.assertRaisesRegex(InputError, "hostname must not be empty"):
            analyze_bundle(bundle, AT, hostname="   ")

    def test_no_leaf_with_hostname(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
        )
        analysis = analyze_bundle(bundle_of(root), AT, hostname="root.test")
        no_leaf = [f for f in analysis.findings if f.code == "no-leaf"]
        self.assertEqual(len(no_leaf), 1)
        self.assertEqual(no_leaf[0].line, 1)
        self.assertIn("no end-entity", no_leaf[0].message)
        without = analyze_bundle(bundle_of(root), AT)
        self.assertNotIn("no-leaf", codes(without.findings))

    def test_parse_problems_become_parse_error_findings(self):
        bundle = parse_bundle(str(EXAMPLES / "broken.pem"))
        analysis = analyze_bundle(bundle, AT)
        self.assertEqual(codes(analysis.findings), ["parse-error"])
        self.assertEqual(analysis.findings[0].severity, "error")
        self.assertEqual(analysis.findings[0].line, 2)
        self.assertEqual(analysis.chains, ())
        self.assertEqual(analysis.summary(), (1, 0, 1))

    def test_findings_are_sorted_and_deduplicated(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=0,
            rsa_bits=1024,
            sig_alg="rsa-sha1",
            san_dns=(),
            include_san=False,
        )
        intermediate = b.make_cert_der(
            subject=(("CN", "Int"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            path_length=0,
            san_dns=(),
            include_san=False,
        )
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Int"),))
        bundle = bundle_of(leaf, intermediate, root)
        analysis = analyze_bundle(bundle, AT)
        keys = [(f.line, f.code, f.message) for f in analysis.findings]
        self.assertEqual(keys, sorted(keys))
        self.assertEqual(len(keys), len(set(keys)))
        for f in analysis.findings:
            self.assertIn(f.severity, ("error", "warning"))

    def test_analyze_issues_example(self):
        bundle = parse_bundle(str(EXAMPLES / "issues.pem"))
        analysis = analyze_bundle(bundle, AT, hostname="www.example.test")
        self.assertEqual(analysis.summary(), (6, 3, 9))
        self.assertEqual(
            [(f.line, f.severity, f.code) for f in analysis.findings],
            [
                (1, "error", "path-length"),
                (1, "warning", "weak-key"),
                (16, "error", "chain-order"),
                (16, "warning", "weak-signature"),
                (34, "error", "chain-order"),
                (34, "error", "expired"),
                (34, "error", "hostname-mismatch"),
                (56, "error", "chain-order"),
                (56, "warning", "expiring-soon"),
            ],
        )
        self.assertEqual(len(analysis.chains), 2)
        for chain in analysis.chains:
            self.assertTrue(chain.complete)
            self.assertFalse(chain.ordered)

    def test_analyze_missing_example(self):
        bundle = parse_bundle(str(EXAMPLES / "missing.pem"))
        analysis = analyze_bundle(bundle, AT, hostname="www.example.test")
        self.assertEqual(
            sorted(f.code for f in analysis.findings),
            ["hostname-mismatch", "missing-issuer", "not-yet-valid"],
        )
        self.assertEqual(analysis.summary(), (3, 0, 3))
        self.assertEqual(analysis.findings[0].line, 1)

    def test_analyze_ecdsa_example(self):
        bundle = parse_bundle(str(EXAMPLES / "ecdsa.pem"))
        analysis = analyze_bundle(bundle, AT, hostname="api.wild.example.test")
        self.assertEqual(analysis.findings, ())
        self.assertEqual(analysis.summary(), (0, 0, 0))
        self.assertEqual(analysis.chains[0].certificates, (0, 1))


class InventoryStatsDiffTests(unittest.TestCase):
    def test_inventory_entries(self):
        bundle = parse_bundle(str(EXAMPLES / "issues.pem"))
        entries = inventory_entries(bundle, AT)
        self.assertEqual(
            [(entry.role, entry.status) for entry in entries],
            [
                ("root", "valid"),
                ("intermediate", "valid"),
                ("leaf", "expired"),
                ("leaf", "expiring-soon"),
            ],
        )

    def test_stats_for_issues(self):
        analysis = analyze_bundle(
            parse_bundle(str(EXAMPLES / "issues.pem")), AT, hostname="www.example.test"
        )
        stats = stats_for(analysis)
        self.assertEqual(stats.certificates, 4)
        self.assertEqual(stats.leaves, 2)
        self.assertEqual(stats.intermediates, 1)
        self.assertEqual(stats.roots, 1)
        self.assertEqual(stats.expired, 1)
        self.assertEqual(stats.expiring_soon, 1)
        self.assertEqual(stats.not_yet_valid, 0)
        self.assertEqual(stats.invalid_validity, 0)
        self.assertEqual(stats.valid, 2)
        self.assertEqual(stats.chains, 2)
        self.assertEqual(stats.signature_algorithms, {"RSA-SHA1": 1, "RSA-SHA256": 3})
        self.assertEqual(stats.key_algorithms, {"RSA": 4})
        self.assertEqual(format_time(stats.earliest_expiry), "2026-12-01T00:00:00Z")
        self.assertEqual((stats.errors, stats.warnings, stats.findings), (6, 3, 9))

    def test_stats_for_clean_and_invalid_validity(self):
        clean = stats_for(analyze_bundle(parse_bundle(str(EXAMPLES / "clean.pem")), AT))
        self.assertEqual(clean.certificates, 3)
        self.assertEqual(clean.valid, 3)
        self.assertEqual(clean.signature_algorithms, {"RSA-SHA256": 3})
        self.assertEqual(clean.key_algorithms, {"RSA": 3})
        self.assertEqual((clean.errors, clean.warnings), (0, 0))
        invalid = b.make_cert_der(not_before=b.utc(2027, 1, 1), not_after=b.utc(2027, 1, 1))
        stats = stats_for(analyze_bundle(bundle_of(invalid), AT))
        self.assertEqual(stats.invalid_validity, 1)
        self.assertEqual(stats.valid, 0)
        self.assertEqual(stats.earliest_expiry, b.utc(2027, 1, 1))

    def test_stats_ecdsa(self):
        stats = stats_for(analyze_bundle(parse_bundle(str(EXAMPLES / "ecdsa.pem")), AT))
        self.assertEqual(stats.signature_algorithms, {"ECDSA-SHA256": 2})
        self.assertEqual(stats.key_algorithms, {"EC": 2})
        self.assertEqual((stats.leaves, stats.roots, stats.intermediates), (1, 1, 0))

    def test_diff_identical(self):
        bundle = parse_bundle(str(EXAMPLES / "clean.pem"))
        result = diff_bundles(bundle, bundle)
        self.assertEqual(result.changes, ())
        self.assertEqual((result.old_count, result.new_count), (3, 3))

    def test_diff_added_removed_changed_order(self):
        root = b.make_cert_der(
            subject=(("CN", "Root"),),
            issuer=(("CN", "Root"),),
            is_ca=True,
            san_dns=(),
            include_san=False,
            serial=1,
        )
        leaf = b.make_cert_der(subject=(("CN", "leaf.test"),), issuer=(("CN", "Root"),), serial=2)
        extra = b.make_cert_der(subject=(("CN", "extra.test"),), issuer=(("CN", "Root"),), serial=3)
        old = bundle_of(root, leaf)
        new = bundle_of(root, extra)
        result = diff_bundles(old, new)
        self.assertEqual([change.kind for change in result.changes], ["removed", "added"])
        removed, added = result.changes
        self.assertEqual((removed.old_index, removed.new_index), (1, None))
        self.assertEqual(removed.subject, "CN=leaf.test")
        self.assertEqual(removed.serial, "2")
        self.assertEqual((added.old_index, added.new_index), (None, 1))
        self.assertEqual(added.subject, "CN=extra.test")
        self.assertEqual(added.serial, "3")

    def test_diff_changed_fields(self):
        old_cert = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            issuer=(("CN", "Root"),),
            serial=7,
            not_after=b.utc(2027, 1, 1),
            san_dns=("leaf.test",),
        )
        new_cert = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            issuer=(("CN", "Root"),),
            serial=7,
            not_after=b.utc(2028, 1, 1),
            san_dns=("leaf.test", "new.test"),
            is_ca=True,
            path_length=1,
        )
        result = diff_bundles(bundle_of(old_cert), bundle_of(new_cert))
        self.assertEqual(len(result.changes), 1)
        change = result.changes[0]
        self.assertEqual(change.kind, "changed")
        self.assertEqual((change.old_index, change.new_index), (0, 0))
        self.assertEqual(change.subject, "CN=leaf.test")
        self.assertEqual(change.serial, "7")
        self.assertEqual(
            [(field.field, field.old, field.new) for field in change.fields],
            [
                ("not_after", "2027-01-01T00:00:00Z", "2028-01-01T00:00:00Z"),
                ("san", "DNS:leaf.test", "DNS:leaf.test, DNS:new.test"),
                ("is_ca", "false", "true"),
            ],
        )

    def test_diff_changed_only_fingerprint(self):
        old_cert = b.make_cert_der(subject=(("CN", "leaf.test"),), serial=9, signature=b"\x01")
        new_cert = b.make_cert_der(subject=(("CN", "leaf.test"),), serial=9, signature=b"\x02")
        result = diff_bundles(bundle_of(old_cert), bundle_of(new_cert))
        change = result.changes[0]
        self.assertEqual([field.field for field in change.fields], ["fingerprint"])
        self.assertNotEqual(change.fields[0].old, change.fields[0].new)
        self.assertEqual(change.fields[0].old, parse_certificate(old_cert, 0, 1).fingerprint)

    def test_diff_signature_algorithm_and_public_key_fields(self):
        old_cert = b.make_cert_der(subject=(("CN", "leaf.test"),), serial=9, sig_alg="rsa-sha256")
        new_cert = b.make_cert_der(
            subject=(("CN", "leaf.test"),), serial=9, sig_alg="rsa-sha384", rsa_bits=3072
        )
        result = diff_bundles(bundle_of(old_cert), bundle_of(new_cert))
        fields = [field.field for field in result.changes[0].fields]
        self.assertEqual(fields, ["signature_algorithm", "public_key"])
        self.assertEqual(result.changes[0].fields[1].old, "RSA 2048 bits")
        self.assertEqual(result.changes[0].fields[1].new, "RSA 3072 bits")

    def test_diff_not_before_and_ec_key_change(self):
        old_cert = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            serial=9,
            not_before=b.utc(2026, 1, 1),
            key_alg="ec",
            curve="P-256",
        )
        new_cert = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            serial=9,
            not_before=b.utc(2026, 6, 1),
            key_alg="ec",
            curve="P-384",
        )
        fields = diff_bundles(bundle_of(old_cert), bundle_of(new_cert)).changes[0].fields
        self.assertEqual(
            [(field.field, field.old, field.new) for field in fields],
            [
                ("not_before", "2026-01-01T00:00:00Z", "2026-06-01T00:00:00Z"),
                ("public_key", "EC P-256 (256 bits)", "EC P-384 (384 bits)"),
            ],
        )

    def test_diff_identity_uses_canonical_subject_and_serial(self):
        old_cert = b.make_cert_der(
            subject=(("CN", "Leaf.Test"),),
            issuer=(("CN", "Root"),),
            serial=5,
            not_after=b.utc(2027, 1, 1),
        )
        new_cert = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            issuer=(("CN", "Root"),),
            serial=5,
            not_after=b.utc(2028, 1, 1),
        )
        result = diff_bundles(bundle_of(old_cert), bundle_of(new_cert))
        self.assertEqual([c.kind for c in result.changes], ["changed"])
        self.assertEqual(result.changes[0].fields[0].field, "not_after")
        different_serial = b.make_cert_der(
            subject=(("CN", "leaf.test"),),
            issuer=(("CN", "Root"),),
            serial=6,
        )
        kinds = [
            c.kind for c in diff_bundles(bundle_of(old_cert), bundle_of(different_serial)).changes
        ]
        self.assertEqual(kinds, ["removed", "added"])

    def test_diff_duplicate_identities_keep_first(self):
        first = b.make_cert_der(
            subject=(("CN", "dup.test"),), serial=1, not_after=b.utc(2027, 1, 1)
        )
        second = b.make_cert_der(
            subject=(("CN", "dup.test"),), serial=1, not_after=b.utc(2028, 1, 1)
        )
        result = diff_bundles(bundle_of(first, second), bundle_of(first))
        self.assertEqual(result.changes, ())
        result2 = diff_bundles(bundle_of(first), bundle_of(first, second))
        self.assertEqual(result2.changes, ())

    def test_diff_examples(self):
        clean = parse_bundle(str(EXAMPLES / "clean.pem"))
        ecdsa = parse_bundle(str(EXAMPLES / "ecdsa.pem"))
        result = diff_bundles(ecdsa, clean)
        self.assertEqual((result.old_count, result.new_count), (2, 3))
        self.assertEqual(
            [(c.kind, c.old_index, c.new_index, c.subject) for c in result.changes],
            [
                ("removed", 0, None, "CN=ec.example.test, O=Certdiff Examples"),
                ("removed", 1, None, "CN=Certdiff EC Root CA, O=Certdiff Examples"),
                ("added", None, 0, "CN=www.example.test, O=Certdiff Examples"),
                ("added", None, 1, "CN=Certdiff Test Intermediate CA, O=Certdiff Examples"),
                ("added", None, 2, "CN=Certdiff Test Root CA, O=Certdiff Examples"),
            ],
        )
        same = diff_bundles(clean, clean)
        self.assertEqual(same.changes, ())


if __name__ == "__main__":
    unittest.main()
