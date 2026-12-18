"""PEM scanning, strict DER decoding and X.509 field parsing."""

from __future__ import annotations

import base64
import unittest
from datetime import datetime, timezone

from certdiff import asn1
from certdiff.errors import InputError
from certdiff.parser import (
    load_valid_bundle,
    parse_bundle,
    parse_bundle_text,
    parse_certificate,
    parse_name,
    parse_public_key,
)
from tests import builders as b
from tests.support import EXAMPLES, TempDirTestCase


class DerTests(unittest.TestCase):
    def test_short_and_long_lengths(self):
        node, end = asn1.parse_der(b"\x04\x03abc")
        self.assertEqual((node.tag, node.content, end), (4, b"abc", 5))
        node, end = asn1.parse_der(b"\x04\x81\x80" + b"x" * 128)
        self.assertEqual(len(node.content), 128)
        self.assertEqual(end, 131)
        node, _end = asn1.parse_der(b"\x04\x82\x01\x00" + b"y" * 256)
        self.assertEqual(len(node.content), 256)

    def test_invalid_length_forms(self):
        for data, message in (
            (b"\x04", "unexpected end of DER length"),
            (b"\x04\x80", "indefinite length"),
            (b"\x04\x82\x01\x00abc", "extends past the end"),
            (b"\x04\x82\x00\x80" + b"x" * 128, "non-minimal DER length"),
            (b"\x04\x85\x01\x00\x00\x00\x00", "DER length field is too large"),
            (b"\x04\x82\x01", "truncated DER length"),
            (b"", "unexpected end of DER data"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(asn1.DerError, message):
                    asn1.parse_der(data)

    def test_high_tag_number_rejected(self):
        with self.assertRaisesRegex(asn1.DerError, "high-tag-number"):
            asn1.parse_der(b"\x1f\x01\x00")

    def test_exact_rejects_trailing_bytes(self):
        with self.assertRaisesRegex(asn1.DerError, "trailing data"):
            asn1.parse_der_exact(b"\x05\x00\x00")

    def test_boolean(self):
        self.assertTrue(asn1.decode_boolean(asn1.parse_der_exact(b"\x01\x01\xff")))
        self.assertFalse(asn1.decode_boolean(asn1.parse_der_exact(b"\x01\x01\x00")))
        for raw in (b"\x01\x01\x01", b"\x01\x00", b"\x01\x02\x00\x00", b"\x02\x01\x00"):
            with self.subTest(raw=raw):
                with self.assertRaises(asn1.DerError):
                    asn1.decode_boolean(asn1.parse_der_exact(raw))

    def test_integer(self):
        self.assertEqual(asn1.decode_integer(asn1.parse_der_exact(b"\x02\x01\x00")), 0)
        self.assertEqual(asn1.decode_integer(asn1.parse_der_exact(b"\x02\x02\x00\x80")), 128)
        self.assertEqual(asn1.decode_integer(asn1.parse_der_exact(b"\x02\x01\x7f")), 127)
        for raw, message in (
            (b"\x02\x00", "empty INTEGER"),
            (b"\x02\x01\x80", "negative INTEGER"),
            (b"\x02\x02\x00\x7f", "non-minimal INTEGER"),
            (b"\x02\x02\x00\x01", "non-minimal INTEGER"),
            (b"\x05\x00", "expected INTEGER"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(asn1.DerError, message):
                    asn1.decode_integer(asn1.parse_der_exact(raw))

    def test_oid(self):
        for dotted in ("1.2.840.113549.1.1.11", "2.5.29.17", "1.3.101.112", "2.999.3"):
            with self.subTest(dotted=dotted):
                self.assertEqual(asn1.decode_oid(asn1.parse_der_exact(b.oid(dotted))), dotted)
        self.assertEqual(asn1.decode_oid(asn1.parse_der_exact(b"\x06\x03\x55\x04\x03")), "2.5.4.3")
        for raw, message in (
            (b"\x06\x00", "empty OBJECT IDENTIFIER"),
            (b"\x06\x02\x2a\x80", "truncated OBJECT IDENTIFIER"),
            (b"\x06\x02\x80\x01", "non-minimal OBJECT IDENTIFIER arc"),
            (b"\x05\x00", "expected OBJECT IDENTIFIER"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(asn1.DerError, message):
                    asn1.decode_oid(asn1.parse_der_exact(raw))

    def test_bit_string(self):
        self.assertEqual(asn1.decode_bit_string(asn1.parse_der_exact(b"\x03\x01\x00")), (b"", 0))
        self.assertEqual(
            asn1.decode_bit_string(asn1.parse_der_exact(b"\x03\x02\x07\x80")), (b"\x80", 7)
        )
        self.assertEqual(asn1.bit_string_bits(b"\xa0", 3), [True, False, True, False, False])
        for raw in (b"\x03\x00", b"\x03\x01\x08", b"\x03\x01\x01", b"\x03\x02\x01\x01"):
            with self.subTest(raw=raw):
                with self.assertRaises(asn1.DerError):
                    asn1.decode_bit_string(asn1.parse_der_exact(raw))

    def test_strings(self):
        self.assertEqual(asn1.decode_string(asn1.parse_der_exact(b.utf8("žluť"))), "žluť")
        self.assertEqual(asn1.decode_string(asn1.parse_der_exact(b.printable("abc"))), "abc")
        self.assertEqual(
            asn1.decode_string(asn1.parse_der_exact(b"\x14\x02\xe9a")),
            "éa",
        )
        self.assertEqual(asn1.decode_string(asn1.parse_der_exact(b.der(0x1E, b"\x00A"))), "A")
        self.assertEqual(
            asn1.decode_string(asn1.parse_der_exact(b.der(0x1C, b"\x00\x00\x00A"))), "A"
        )
        with self.assertRaises(asn1.DerError):
            asn1.decode_string(asn1.parse_der_exact(b"\x04\x01A"))
        with self.assertRaises(asn1.DerError):
            asn1.decode_string(asn1.parse_der_exact(b"\x0c\x02\xc3\x28"))

    def test_times(self):
        self.assertEqual(
            asn1.decode_time(asn1.parse_der_exact(b.utc_time(b.utc(2026, 12, 18, 1, 2, 3)))),
            datetime(2026, 12, 18, 1, 2, 3, tzinfo=timezone.utc),
        )
        self.assertEqual(
            asn1.decode_time(asn1.parse_der_exact(b"\x17\x0d491231235959Z")),
            datetime(2049, 12, 31, 23, 59, 59, tzinfo=timezone.utc),
        )
        self.assertEqual(
            asn1.decode_time(asn1.parse_der_exact(b"\x17\x0d500101000000Z")),
            datetime(1950, 1, 1, tzinfo=timezone.utc),
        )
        self.assertEqual(
            asn1.decode_time(asn1.parse_der_exact(b.generalized_time(b.utc(2050, 1, 1)))),
            datetime(2050, 1, 1, tzinfo=timezone.utc),
        )
        for raw, message in (
            (b"\x17\x0c26010100000Z", "invalid UTCTime"),
            (b"\x17\x0d261301000000Z", "invalid UTCTime"),
            (b"\x18\x0e2026010100000Z", "invalid GeneralizedTime"),
            (b"\x18\x0f20261301000000Z", "invalid GeneralizedTime"),
            (b"\x04\x01A", "expected UTCTime or GeneralizedTime"),
            (b"\x17\x0d260101000000\xff", "not ASCII"),
        ):
            with self.subTest(message=message):
                with self.assertRaisesRegex(asn1.DerError, message):
                    asn1.decode_time(asn1.parse_der_exact(raw))

    def test_context_node(self):
        wrapper = asn1.parse_der_exact(b.explicit(0, b.integer(1)))
        self.assertEqual(asn1.decode_integer(asn1.context_node(wrapper, 0)), 1)
        self.assertIsNone(asn1.context_node(wrapper, 1))
        with self.assertRaisesRegex(asn1.DerError, "one value"):
            asn1.context_node(asn1.parse_der_exact(b.explicit(0, b.integer(1) + b.integer(2))), 0)


class CertificateParsingTests(unittest.TestCase):
    def test_default_synthetic_certificate(self):
        cert = parse_certificate(b.make_cert_der(), 0, 1)
        self.assertEqual(cert.version, 3)
        self.assertEqual(cert.serial, 1)
        self.assertEqual(cert.serial_hex, "1")
        self.assertEqual(cert.subject.display(), "CN=leaf.example.test")
        self.assertEqual(cert.issuer.display(), "CN=Test Root CA")
        self.assertEqual(cert.not_before, b.utc(2026, 1, 1))
        self.assertEqual(cert.not_after, b.utc(2027, 12, 31))
        self.assertEqual(cert.public_key.algorithm, "RSA")
        self.assertEqual(cert.public_key.bits, 2048)
        self.assertEqual(cert.public_key.summary(), "RSA 2048 bits")
        self.assertTrue(cert.is_ca is False)
        self.assertIsNone(cert.path_length)
        self.assertEqual(cert.key_usage, ("digitalSignature",))
        self.assertEqual(cert.extended_key_usage, ("serverAuth",))
        self.assertEqual(cert.san_dns, ("leaf.example.test",))
        self.assertEqual(cert.san_ips, ())
        self.assertTrue(cert.has_san)
        self.assertEqual(cert.signature_algorithm, "RSA-SHA256")
        self.assertFalse(cert.signature_weak)
        self.assertEqual(cert.signature, b"\x01\x02\x03\x04")
        self.assertEqual(
            [ext.name for ext in cert.extensions],
            [
                "basicConstraints",
                "keyUsage",
                "extKeyUsage",
                "subjectAltName",
                "subjectKeyIdentifier",
                "authorityKeyIdentifier",
            ],
        )
        self.assertTrue(cert.extensions[0].critical)
        self.assertTrue(cert.extensions[0].summary == "CA=false")
        self.assertEqual(cert.extensions[3].summary, "DNS:leaf.example.test")
        self.assertEqual(cert.extensions[4].summary, "01:02:03")
        self.assertEqual(cert.extensions[5].summary, "04:05:06")
        self.assertEqual(cert.self_issued(), False)
        self.assertEqual(cert.role(), "leaf")
        self.assertTrue(cert.subject_key_id and cert.authority_key_id)

    def test_ca_roles(self):
        root = parse_certificate(
            b.make_cert_der(
                subject=(("CN", "Root"),), issuer=(("CN", "Root"),), is_ca=True, path_length=2
            ),
            0,
            1,
        )
        self.assertTrue(root.self_issued())
        self.assertEqual(root.role(), "root")
        self.assertEqual(root.path_length, 2)
        self.assertIn("pathlen=2", root.extensions[0].summary)
        intermediate = parse_certificate(
            b.make_cert_der(subject=(("CN", "Int"),), is_ca=True, path_length=None), 0, 1
        )
        self.assertEqual(intermediate.role(), "intermediate")
        self.assertIn("CA=true", intermediate.extensions[0].summary)
        self.assertNotIn("pathlen", intermediate.extensions[0].summary)

    def test_name_canonicalization(self):
        multi_rdn = b.seq(
            b.set_of(
                b.seq(b.oid("2.5.4.10"), b.utf8(" Org ")),
                b.seq(b.oid("2.5.4.3"), b.utf8("  A  b ")),
            )
        )
        first = parse_name(asn1.parse_der_exact(multi_rdn))
        second = parse_name(
            asn1.parse_der_exact(
                b.seq(
                    b.set_of(
                        b.seq(b.oid("2.5.4.3"), b.utf8("a b")),
                        b.seq(b.oid("2.5.4.10"), b.utf8("org")),
                    )
                )
            )
        )
        expected = ((("2.5.4.10", "org"), ("2.5.4.3", "a b")),)
        self.assertEqual(first.canonical(), expected)
        self.assertEqual(second.canonical(), expected)
        ordered = parse_name(asn1.parse_der_exact(b.name((("CN", "  A  b "), ("O", "Org")))))
        self.assertEqual(ordered.display(), "CN=  A  b , O=Org")
        self.assertEqual(ordered.canonical(), ((("2.5.4.3", "a b"),), (("2.5.4.10", "org"),)))
        self.assertEqual(parse_name(asn1.parse_der_exact(b.seq())).display(), "(empty name)")

    def test_name_errors(self):
        for raw in (
            b.der(0x04, b"x"),
            b.seq(b.utf8("x")),
            b.seq(b.set_of(b.seq(b.oid("2.5.4.3")))),
            b.seq(b.set_of(b.seq(b.integer(1), b.utf8("x")))),
            b.seq(b.set_of(b.seq(b.oid("2.5.4.3"), b.octet(b"x")))),
        ):
            with self.subTest(raw=raw):
                with self.assertRaises(asn1.DerError):
                    parse_name(asn1.parse_der_exact(raw))

    def test_san_with_ips_and_other_entries(self):
        cert = parse_certificate(
            b.make_cert_der(san_dns=("a.example.test",), san_ips=("192.0.2.10", "2001:db8::1")),
            0,
            1,
        )
        self.assertEqual(cert.san_dns, ("a.example.test",))
        self.assertEqual(cert.san_ips, ("192.0.2.10", "2001:db8::1"))
        self.assertIn("IP:2001:db8::1", cert.extensions[3].summary)

    def test_san_without_dns_or_ip_entries(self):
        der = b.make_cert_der(
            san_dns=(),
            include_san=False,
            extra_extensions=(b.extension("2.5.29.17", False, b.seq()),),
        )
        cert = parse_certificate(der, 0, 1)
        self.assertTrue(cert.has_san)
        self.assertEqual(cert.san_dns, ())
        self.assertEqual(cert.extensions[-1].summary, "present (no DNS or IP entries)")

    def test_extension_summary_variants(self):
        der = b.make_cert_der(
            key_usage=(),
            extended_key_usage=(),
            san_dns=(),
            include_san=False,
            extra_extensions=(
                b.ext_unknown(),
                b.extension("2.5.29.17", False, b.seq(b.primitive_context(7, b"\x01\x02"))),
            ),
        )
        with self.assertRaisesRegex(asn1.DerError, "iPAddress SAN"):
            parse_certificate(der, 0, 1)
        der = b.make_cert_der(
            key_usage=(), extended_key_usage=("serverAuth", "clientAuth", "1.2.3.4")
        )
        cert = parse_certificate(der, 0, 1)
        self.assertEqual(cert.key_usage, ())
        self.assertEqual(cert.extensions[1].summary, "none")
        self.assertEqual(cert.extended_key_usage, ("serverAuth", "clientAuth", "1.2.3.4"))
        self.assertIn("1.2.3.4", cert.extensions[2].summary)

    def test_unknown_critical_extension_is_recorded(self):
        der = b.make_cert_der(
            extended_key_usage=("serverAuth",),
            extra_extensions=(b.ext_unknown(critical=True),),
        )
        cert = parse_certificate(der, 0, 1)
        self.assertEqual(cert.extensions[-1].summary, "5 bytes")
        self.assertTrue(cert.extensions[-1].critical)
        self.assertEqual(cert.extensions[-1].name, "OID 1.2.3.4.5.6")

    def test_public_key_forms(self):
        ec = parse_certificate(b.make_cert_der(key_alg="ec", curve="P-384"), 0, 1)
        self.assertEqual(ec.public_key.algorithm, "EC")
        self.assertEqual(ec.public_key.curve, "P-384")
        self.assertEqual(ec.public_key.bits, 384)
        self.assertEqual(ec.public_key.summary(), "EC P-384 (384 bits)")
        ed = parse_certificate(b.make_cert_der(key_alg="ed25519"), 0, 1)
        self.assertEqual(ed.public_key.algorithm, "Ed25519")
        self.assertEqual(ed.public_key.bits, 256)
        self.assertEqual(ed.public_key.summary(), "Ed25519 (256 bits)")
        dsa = parse_certificate(b.make_cert_der(key_alg="dsa"), 0, 1)
        self.assertEqual(dsa.public_key.algorithm, "DSA")
        self.assertEqual(dsa.public_key.bits, 1024)
        unknown = parse_certificate(b.make_cert_der(key_alg="unknown"), 0, 1)
        self.assertEqual(unknown.public_key.algorithm, "Unknown")
        self.assertEqual(unknown.public_key.summary(), "Unknown")
        bad_curve = parse_certificate(b.make_cert_der(key_alg="ec", curve="none"), 0, 1)
        self.assertIsNone(bad_curve.public_key.curve)
        self.assertIn("unsupported curve", bad_curve.public_key.summary())

    def test_public_key_errors(self):
        def custom(spki: bytes) -> bytes:
            # Replace the SPKI by parsing is awkward; build a certificate manually.
            tbs = b.seq(
                b.explicit(0, b.integer(2)),
                b.integer(1),
                b.algorithm_identifier("rsa-sha256"),
                b.name((("CN", "Leaf"),)),
                b.seq(b.utc_time(b.utc(2026, 1, 1)), b.utc_time(b.utc(2027, 1, 1))),
                b.name((("CN", "Leaf"),)),
                spki,
            )
            return b.seq(tbs, b.algorithm_identifier("rsa-sha256"), b.bit_string(b"\x01"))

        cases = [
            b.seq(
                b.seq(b.oid("1.2.840.113549.1.1.1")),
                b.bit_string(b.seq(b.integer(15), b.integer(2))),
            ),
            b.seq(
                b.seq(b.oid("1.2.840.113549.1.1.1")),
                b.bit_string(b.seq(b.integer(15), b.integer(1))),
            ),
            b.seq(
                b.seq(b.oid("1.2.840.113549.1.1.1")),
                b.bit_string(b.seq(b.integer(0), b.integer(3))),
            ),
            b.seq(
                b.seq(b.oid("1.2.840.113549.1.1.1")),
                b.bit_string(
                    b.seq(
                        b.integer(15),
                    )
                ),
            ),
            b.seq(b.seq(b.oid("1.2.840.113549.1.1.1"), b.null()), b.bit_string(b"\x01", 1)),
            b.seq(b.seq(b.oid("1.2.840.10045.2.1")), b.bit_string(b"\x04\x01")),
            b.seq(
                b.seq(b.oid("1.2.840.10045.2.1"), b.oid("1.2.840.10045.3.1.7")),
                b.bit_string(b"\x04" + b"\x01" * 64),
            ),
            b.seq(b.seq(b.oid("1.3.101.112")), b.bit_string(b"\x00" * 31)),
            b.seq(b.seq(b.oid("1.3.101.112")), b.bit_string(b"\x00" * 32, 1)),
            b.seq(b.seq(b.oid("1.2.840.113549.1.1.1"), b.integer(1)), b.bit_string(b"\x00")),
            b.seq(b.seq(b.oid("1.2.840.113549.1.1.1"), b.null(), b.null()), b.bit_string(b"\x00")),
            b.der(0x04, b"x"),
        ]
        for spki in cases:
            with self.subTest(spki=spki.hex()[:24]):
                with self.assertRaises(asn1.DerError):
                    parse_certificate(custom(spki), 0, 1)

    def test_ed25519_key_payload_length_and_unknown_alg(self):
        self.assertEqual(b.spki_unknown()[0], 0x30)
        cert = parse_certificate(b.make_cert_der(key_alg="unknown"), 0, 1)
        self.assertIsNone(cert.public_key.bits)

    def test_public_key_direct(self):
        key = parse_public_key(asn1.parse_der_exact(b.spki_ec("P-521")))
        self.assertEqual(key.summary(), "EC P-521 (521 bits)")
        with self.assertRaises(asn1.DerError):
            parse_public_key(asn1.parse_der_exact(b.seq(b.der(0x04, b"x"), b.bit_string(b""))))

    def test_high_serial_number_is_positive(self):
        cert = parse_certificate(b.make_cert_der(serial=0xFF), 0, 1)
        self.assertEqual(cert.serial, 255)
        self.assertEqual(cert.serial_hex, "FF")

    def test_unique_ids_and_version_forms(self):
        cert = parse_certificate(b.make_cert_der(unique_ids=True, version=2), 0, 1)
        self.assertEqual(cert.version, 2)
        cert1 = parse_certificate(b.make_cert_der(version=1), 0, 1)
        self.assertEqual(cert1.version, 1)
        der = b.make_cert_der(version=3, subject_value_tag="printable")
        self.assertEqual(parse_certificate(der, 0, 1).subject.display(), "CN=leaf.example.test")
        for version in (4, 5):
            with self.assertRaisesRegex(asn1.DerError, "unsupported certificate version"):
                parse_certificate(b.make_cert_der(version=version), 0, 1)

    def test_certificate_structure_errors(self):
        good = b.make_cert_der()
        # Not a SEQUENCE.
        with self.assertRaisesRegex(asn1.DerError, "not a SEQUENCE"):
            parse_certificate(b.octet(b"x"), 0, 1)
        # Wrong number of outer elements.
        with self.assertRaisesRegex(asn1.DerError, "three elements"):
            parse_certificate(b.seq(b.integer(1), b.integer(2)), 0, 1)
        # Signature not a BIT STRING.
        inner = asn1.children(asn1.parse_der_exact(good))
        with self.assertRaisesRegex(asn1.DerError, "signatureValue is not a BIT STRING"):
            parse_certificate(b.seq(inner[0].raw, inner[1].raw, b.octet(b"x")), 0, 1)
        with self.assertRaisesRegex(asn1.DerError, "unused bits"):
            parse_certificate(b.seq(inner[0].raw, inner[1].raw, b.bit_string(b"\x00", 1)), 0, 1)
        # Malformed tbs.
        with self.assertRaises(asn1.DerError):
            parse_certificate(b.seq(b.octet(b"x"), inner[1].raw, inner[2].raw), 0, 1)
        with self.assertRaisesRegex(asn1.DerError, "missing required fields"):
            parse_certificate(b.seq(b.seq(b.integer(1)), inner[1].raw, inner[2].raw), 0, 1)
        with self.assertRaisesRegex(asn1.DerError, "version wrapper"):
            parse_certificate(
                b.seq(b.seq(b.explicit(0, b.octet(b"x"))), inner[1].raw, inner[2].raw), 0, 1
            )

    def test_algorithm_identifier_errors(self):
        for alg in (
            b.der(0x04, b"x"),
            b.seq(),
            b.seq(b.integer(1)),
            b.seq(b.oid("1.2.840.113549.1.1.11"), b.null(), b.null()),
            b.seq(b.oid("1.2.840.113549.1.1.11"), b.octet(b"x")),
            b.seq(b.oid("1.2.840.113549.1.1.11"), b.der(0x05, b"x")),
            b.seq(b.oid("1.2.840.10045.4.3.2"), b.null()),
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.octet(b"x")),
        ):
            with self.subTest(alg=alg.hex()[:30]):
                tbs = b.seq(
                    b.explicit(0, b.integer(2)),
                    b.integer(1),
                    b.algorithm_identifier("rsa-sha256"),
                    b.name((("CN", "Leaf"),)),
                    b.seq(b.utc_time(b.utc(2026, 1, 1)), b.utc_time(b.utc(2027, 1, 1))),
                    b.name((("CN", "Leaf"),)),
                    b.spki_rsa(),
                )
                with self.assertRaises(asn1.DerError):
                    parse_certificate(b.seq(tbs, alg, b.bit_string(b"\x01")), 0, 1)

    def test_pss_parameter_variants(self):
        def cert_with_alg(alg: bytes) -> bytes:
            tbs = b.seq(
                b.explicit(0, b.integer(2)),
                b.integer(1),
                alg,
                b.name((("CN", "Leaf"),)),
                b.seq(b.utc_time(b.utc(2026, 1, 1)), b.utc_time(b.utc(2027, 1, 1))),
                b.name((("CN", "Leaf"),)),
                b.spki_rsa(),
            )
            return b.seq(tbs, alg, b.bit_string(b"\x01"))

        default = parse_certificate(cert_with_alg(b.algorithm_identifier("pss-default")), 0, 1)
        self.assertEqual(default.signature_algorithm, "RSA-PSS-SHA1")
        self.assertEqual(default.pss_hash, "sha1")
        self.assertEqual(default.pss_mgf_hash, "sha1")
        self.assertEqual(default.pss_salt_length, 20)
        self.assertEqual(default.pss_trailer_field, 1)
        self.assertTrue(default.signature_weak)
        explicit = parse_certificate(cert_with_alg(b.algorithm_identifier("pss")), 0, 1)
        self.assertEqual(explicit.signature_algorithm, "RSA-PSS-SHA256")
        self.assertEqual(explicit.pss_salt_length, 32)
        self.assertFalse(explicit.signature_weak)

        bad_params = [
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(0, b.seq(b.oid("1.2.3"))))),
            b.seq(
                b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(0, b.algorithm_identifier("pss")))
            ),
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(1, b.seq(b.oid("1.2.3"))))),
            b.seq(
                b.oid("1.2.840.113549.1.1.10"),
                b.seq(b.explicit(1, b.seq(b.oid("1.2.840.113549.1.1.8")))),
            ),
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(2, b.octet(b"x")))),
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(3, b.octet(b"x")))),
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(4, b.integer(1)))),
            b.seq(
                b.oid("1.2.840.113549.1.1.10"),
                b.seq(
                    b.explicit(0, b.hash_algorithm_identifier("sha256")),
                    b.explicit(0, b.hash_algorithm_identifier("sha256")),
                ),
            ),
            b.seq(b.oid("1.2.840.113549.1.1.10"), b.seq(b.explicit(0, b.octet(b"x")))),
            b.seq(
                b.oid("1.2.840.113549.1.1.10"),
                b.seq(b.explicit(0, b.seq(b.oid("2.16.840.1.101.3.4.2.1"), b.null(), b.null()))),
            ),
        ]
        for alg in bad_params:
            with self.subTest(params=alg.hex()[:40]):
                with self.assertRaises(asn1.DerError):
                    parse_certificate(cert_with_alg(alg), 0, 1)

    def test_pss_duplicate_and_mgf_errors(self):
        hash_alg = b.hash_algorithm_identifier("sha256")
        mgf = b.seq(b.oid("1.2.840.113549.1.1.8"), hash_alg)
        cases = [
            b.seq(b.explicit(0, hash_alg), b.explicit(0, hash_alg)),
            b.seq(b.explicit(1, mgf), b.explicit(1, mgf)),
            b.seq(b.explicit(2, b.integer(1)), b.explicit(2, b.integer(1))),
            b.seq(b.explicit(3, b.integer(1)), b.explicit(3, b.integer(1))),
            b.seq(b.explicit(1, b.der(0x04, b"x"))),
            b.seq(b.explicit(1, b.seq(b.oid("1.2.840.113549.1.1.8")))),
            b.seq(b.explicit(1, b.seq(b.integer(1), hash_alg))),
            b.explicit(5, b.integer(1)),
        ]
        for params in cases:
            with self.subTest(params=params.hex()[:40]):
                alg = b.seq(b.oid("1.2.840.113549.1.1.10"), params)
                tbs = b.seq(
                    b.explicit(0, b.integer(2)),
                    b.integer(1),
                    b.algorithm_identifier("rsa-sha256"),
                    b.name((("CN", "Leaf"),)),
                    b.seq(b.utc_time(b.utc(2026, 1, 1)), b.utc_time(b.utc(2027, 1, 1))),
                    b.name((("CN", "Leaf"),)),
                    b.spki_rsa(),
                )
                with self.assertRaises(asn1.DerError):
                    parse_certificate(b.seq(tbs, alg, b.bit_string(b"\x01")), 0, 1)


class ExtensionErrorTests(unittest.TestCase):
    def cert_with_extensions(self, *exts: bytes) -> bytes:
        tbs = b.seq(
            b.explicit(0, b.integer(2)),
            b.integer(1),
            b.algorithm_identifier("rsa-sha256"),
            b.name((("CN", "Leaf"),)),
            b.seq(b.utc_time(b.utc(2026, 1, 1)), b.utc_time(b.utc(2027, 1, 1))),
            b.name((("CN", "Leaf"),)),
            b.spki_rsa(),
            b.explicit(3, b.seq(*exts)),
        )
        return b.seq(tbs, b.algorithm_identifier("rsa-sha256"), b.bit_string(b"\x01"))

    def ext(self, oid: str, value: bytes, critical: bool = False) -> bytes:
        return b.extension(oid, critical, value)

    def test_malformed_extension_bodies(self):
        cases = [
            b.ext_basic_constraints() + self.ext("2.5.29.19", b.seq()),
            self.ext("2.5.29.19", b.der(0x04, b"x")),
            self.ext("2.5.29.19", b.seq(b.boolean(True), b.octet(b"x"))),
            self.ext("2.5.29.15", b.octet(b"x")),
            self.ext("2.5.29.15", b"\x03\x01\x08"),
            self.ext("2.5.29.37", b.octet(b"x")),
            self.ext("2.5.29.37", b.seq(b.integer(1))),
            self.ext("2.5.29.17", b.octet(b"x")),
            self.ext("2.5.29.17", b.seq(b.der(0x82, b"\xff\xfe"))),
            self.ext("2.5.29.17", b.seq(b.primitive_context(7, b"\x01\x02\x03"))),
            self.ext("2.5.29.14", b.seq()),
            self.ext("2.5.29.35", b.octet(b"x")),
            b.ext_basic_constraints() + self.ext("1.2.3.4", b"") + self.ext("1.2.3.4", b""),
            self.ext("2.5.29.19", b.seq(b.boolean(True), b.integer(1), b.integer(2))),
            self.ext("2.5.29.19", b.seq(b.integer(1), b.boolean(True))),
        ]
        for index, ext in enumerate(cases):
            with self.subTest(index=index):
                with self.assertRaises(asn1.DerError):
                    parse_certificate(self.cert_with_extensions(ext), 0, 1)

    def test_extension_container_errors(self):
        cases = [
            self.ext("2.5.29.19", b.seq(b.boolean(False)))
            + self.ext("2.5.29.19", b.seq(b.boolean(False))),
        ]
        for ext in cases:
            with self.assertRaises(asn1.DerError):
                parse_certificate(self.cert_with_extensions(ext), 0, 1)
        # Extension SEQUENCE with wrong arity or wrong types.
        bad = [
            b.seq(),
            b.seq(b.integer(1), b.octet(b"")),
            b.seq(b.oid("2.5.29.19")),
            b.seq(b.oid("2.5.29.19"), b.octet(b""), b.octet(b""), b.octet(b"")),
            b.der(0x04, b"x"),
            b.seq(b.oid("2.5.29.19"), b.integer(1), b.octet(b"")),
        ]
        for ext in bad:
            with self.subTest(ext=ext.hex()[:30]):
                with self.assertRaises(asn1.DerError):
                    parse_certificate(self.cert_with_extensions(ext), 0, 1)

    def test_extensions_wrapper_errors(self):
        tbs_base = [
            b.explicit(0, b.integer(2)),
            b.integer(1),
            b.algorithm_identifier("rsa-sha256"),
            b.name((("CN", "Leaf"),)),
            b.seq(b.utc_time(b.utc(2026, 1, 1)), b.utc_time(b.utc(2027, 1, 1))),
            b.name((("CN", "Leaf"),)),
            b.spki_rsa(),
        ]
        for extra in (
            b.explicit(3, b.octet(b"x")),
            b.explicit(4, b.octet(b"x")),
            b.primitive_context(5, b"x"),
        ):
            tbs = b.seq(*(tbs_base + [extra]))
            with self.subTest(extra=extra.hex()):
                with self.assertRaises(asn1.DerError):
                    parse_certificate(
                        b.seq(tbs, b.algorithm_identifier("rsa-sha256"), b.bit_string(b"\x01")),
                        0,
                        1,
                    )
        wrapper = b.explicit(3, b.seq(b.ext_basic_constraints()))
        tbs = b.seq(*(tbs_base + [wrapper, wrapper]))
        with self.assertRaisesRegex(asn1.DerError, "duplicate extensions"):
            parse_certificate(
                b.seq(tbs, b.algorithm_identifier("rsa-sha256"), b.bit_string(b"\x01")), 0, 1
            )


class PemBundleTests(TempDirTestCase):
    def test_loads_example_bundles(self):
        for name, count, problems in (
            ("clean.pem", 3, []),
            ("ecdsa.pem", 2, []),
            ("issues.pem", 4, []),
            ("missing.pem", 1, []),
        ):
            with self.subTest(name=name):
                bundle = parse_bundle(str(EXAMPLES / name))
                self.assertEqual(len(bundle.certificates), count)
                self.assertEqual(bundle.problems, problems)
                self.assertFalse(bundle.has_errors())
                self.assertIsNone(bundle.first_problem())
                self.assertEqual(bundle.path, str(EXAMPLES / name))

    def test_broken_example_records_problem(self):
        bundle = parse_bundle(str(EXAMPLES / "broken.pem"))
        self.assertEqual(bundle.certificates, [])
        self.assertEqual(len(bundle.problems), 1)
        self.assertEqual(bundle.problems[0].line, 2)
        self.assertIn("base64", bundle.problems[0].message)
        self.assertTrue(bundle.has_errors())
        with self.assertRaises(InputError) as ctx:
            load_valid_bundle(str(EXAMPLES / "broken.pem"))
        self.assertIn(":2:", str(ctx.exception))

    def test_parse_bundle_text_line_numbers(self):
        first = b.pem_for_der(b.make_cert_der())
        second = b.pem_for_der(b.make_cert_der(subject=(("CN", "second"),)))
        text = "# comment\n\n" + first + "garbage\n" + second
        bundle = parse_bundle_text(text, "mem.pem")
        self.assertEqual([cert.index for cert in bundle.certificates], [0, 1])
        self.assertEqual(bundle.certificates[0].line, 3)
        self.assertEqual(bundle.certificates[1].line, 3 + len(first.splitlines()) + 1)

    def test_non_certificate_labels_are_skipped(self):
        text = (
            b.pem_for_der(b"\x01\x02\x03", label="PRIVATE KEY")
            + b.pem_for_der(b"\x04\x05", label="RSA PRIVATE KEY")
            + b.pem_for_der(b.make_cert_der())
        )
        bundle = parse_bundle_text(text, "mem.pem")
        self.assertEqual(len(bundle.certificates), 1)
        self.assertEqual(bundle.problems, [])
        self.assertEqual(bundle.certificates[0].line, 7)

    def test_no_certificates_is_an_input_error(self):
        for text in ("", "hello\n", b.pem_for_der(b"\x00", label="PUBLIC KEY")):
            with self.subTest(text=text[:20]):
                with self.assertRaisesRegex(InputError, "no CERTIFICATE blocks found"):
                    parse_bundle_text(text, "mem.pem")

    def test_pem_problem_variants(self):
        der = b.make_cert_der()
        good = b.pem_for_der(der)
        valid_b64 = b.pem_for_der(der).splitlines()[1]
        cases = [
            (
                "empty",
                "-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n",
                "empty certificate block",
            ),
            (
                "invalid b64",
                "-----BEGIN CERTIFICATE-----\nnot-base64!!!\n-----END CERTIFICATE-----\n",
                "invalid base64",
            ),
            (
                "bad length",
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n".format(
                    valid_b64[:-1]
                ),
                "invalid base64 length",
            ),
            (
                "mismatched end",
                "-----BEGIN CERTIFICATE-----\n{}\n-----END PUBLIC KEY-----\n".format(valid_b64),
                "END PUBLIC KEY does not match BEGIN CERTIFICATE",
            ),
            (
                "unterminated",
                "-----BEGIN CERTIFICATE-----\n{}\n".format(valid_b64),
                "unterminated CERTIFICATE block",
            ),
            (
                "nested begin",
                good.replace("\n", "\n-----BEGIN CERTIFICATE-----\n", 1),
                "unterminated CERTIFICATE block before line",
            ),
            (
                "invalid der",
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n".format("AAAA"),
                "invalid certificate",
            ),
            (
                "trailing der",
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n".format(
                    base64.b64encode(der + b"\x00").decode()
                ),
                "invalid certificate",
            ),
        ]
        for label, text, message in cases:
            with self.subTest(label=label):
                bundle = parse_bundle_text(text, "mem.pem")
                if label == "nested begin":
                    self.assertEqual(len(bundle.certificates), 1)
                    self.assertEqual(bundle.certificates[0].line, 2)
                else:
                    self.assertEqual(bundle.certificates, [])
                self.assertEqual(len(bundle.problems), 1)
                self.assertEqual(bundle.problems[0].line, 1)
                self.assertIn(message, bundle.problems[0].message)

    def test_problem_lines_and_indices_count_only_valid_certs(self):
        good = b.pem_for_der(b.make_cert_der())
        bad = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
        text = good + bad + good
        bundle = parse_bundle_text(text, "mem.pem")
        self.assertEqual([cert.index for cert in bundle.certificates], [0, 1])
        self.assertEqual(len(bundle.problems), 1)
        self.assertEqual(bundle.problems[0].line, len(good.splitlines()) + 1)
        self.assertEqual(
            bundle.certificates[1].line, len(good.splitlines()) + len(bad.splitlines()) + 1
        )

    def test_whitespace_and_crlf_are_tolerated(self):
        text = b.pem_for_der(b.make_cert_der()).replace("\n", "\r\n")
        bundle = parse_bundle_text(text, "mem.pem")
        self.assertEqual(len(bundle.certificates), 1)
        self.assertEqual(bundle.problems, [])

    def test_nested_begin_ends_the_previous_non_certificate_block(self):
        text = "-----BEGIN PRIVATE KEY-----\nabc\n" + b.pem_for_der(b.make_cert_der())
        bundle = parse_bundle_text(text, "mem.pem")
        self.assertEqual(len(bundle.certificates), 1)
        self.assertEqual(bundle.certificates[0].line, 3)
        self.assertEqual(bundle.problems, [])

    def test_file_errors(self):
        with self.assertRaisesRegex(InputError, "no such file or directory"):
            load_valid_bundle(str(self.tmp / "missing.pem"))
        with self.assertRaisesRegex(InputError, "is a directory"):
            load_valid_bundle(str(self.tmp))
        bad_utf8 = self.write("bad.pem", b"\xff\xfe")
        with self.assertRaisesRegex(InputError, "not valid UTF-8"):
            load_valid_bundle(bad_utf8)


if __name__ == "__main__":
    unittest.main()
