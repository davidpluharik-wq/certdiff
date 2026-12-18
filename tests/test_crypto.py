"""Offline signature verification and elliptic-curve helpers."""

from __future__ import annotations

import dataclasses
import unittest

from certdiff import crypto
from certdiff.oids import (
    ECDSA_SIGNATURES,
    RSA_PKCS1_SIGNATURES,
    signature_display,
    signature_hash,
    signature_is_weak,
)
from certdiff.parser import parse_bundle, parse_certificate
from tests import builders as b
from tests.support import DATA, EXAMPLES


def parsed(name: str):
    return parse_bundle(str(EXAMPLES / name))


def parsed_data(name: str):
    return parse_bundle(str(DATA / name))


class FixtureVerificationTests(unittest.TestCase):
    def test_clean_rsa_chain_verifies(self):
        bundle = parsed("clean.pem")
        leaf, intermediate, root = bundle.certificates
        self.assertEqual(leaf.index, 0)
        self.assertEqual(intermediate.index, 1)
        self.assertEqual(root.index, 2)
        leaf_result = crypto.verify_certificate(leaf, intermediate)
        self.assertEqual(leaf_result.status, "ok")
        self.assertIn("RSA PKCS#1 v1.5 (sha256)", leaf_result.detail)
        self.assertEqual(crypto.verify_certificate(intermediate, root).status, "ok")
        self.assertEqual(crypto.verify_certificate(root, root).status, "ok")

    def test_ecdsa_chain_verifies(self):
        bundle = parsed("ecdsa.pem")
        leaf, root = bundle.certificates
        result = crypto.verify_certificate(leaf, root)
        self.assertEqual(result.status, "ok")
        self.assertIn("ECDSA (sha256)", result.detail)
        self.assertEqual(crypto.verify_certificate(root, root).status, "ok")

    def test_pss_fixture_verifies(self):
        bundle = parsed_data("pss.pem")
        leaf, root = bundle.certificates
        self.assertEqual(leaf.signature_algorithm, "RSA-PSS-SHA256")
        self.assertEqual(leaf.pss_salt_length, 32)
        self.assertEqual(leaf.pss_mgf_hash, "sha256")
        self.assertEqual(leaf.pss_trailer_field, 1)
        result = crypto.verify_certificate(leaf, root)
        self.assertEqual(result.status, "ok", result.detail)
        self.assertIn("RSA-PSS (sha256)", result.detail)
        self.assertEqual(crypto.verify_certificate(root, root).status, "ok")

    def test_p384_and_p521_fixtures_verify(self):
        for name, curve, bits, label in (
            ("ec384.pem", "P-384", 384, "ECDSA (sha384)"),
            ("ec521.pem", "P-521", 521, "ECDSA (sha512)"),
        ):
            with self.subTest(name=name):
                bundle = parsed_data(name)
                leaf, root = bundle.certificates
                self.assertEqual(leaf.public_key.curve, curve)
                self.assertEqual(leaf.public_key.bits, bits)
                result = crypto.verify_certificate(leaf, root)
                self.assertEqual(result.status, "ok", result.detail)
                self.assertIn(label, result.detail)
                self.assertEqual(crypto.verify_certificate(root, root).status, "ok")

    def test_issues_bundle_links_verify(self):
        bundle = parsed("issues.pem")
        root, intermediate, expired, soon = bundle.certificates
        self.assertEqual(crypto.verify_certificate(intermediate, root).status, "ok")
        self.assertEqual(crypto.verify_certificate(expired, intermediate).status, "ok")
        self.assertEqual(crypto.verify_certificate(soon, intermediate).status, "ok")
        self.assertIn("sha1", intermediate.signature_hash or "")
        self.assertEqual(crypto.verify_certificate(root, root).status, "ok")


class TamperTests(unittest.TestCase):
    def test_tampered_rsa_signature_is_invalid(self):
        bundle = parsed("clean.pem")
        leaf, intermediate, _root = bundle.certificates
        broken = dataclasses.replace(
            leaf, signature=leaf.signature[:-1] + bytes([leaf.signature[-1] ^ 1])
        )
        result = crypto.verify_certificate(broken, intermediate)
        self.assertEqual(result.status, "invalid")
        self.assertIn("does not match", result.detail)

    def test_tampered_ecdsa_signature_is_invalid(self):
        bundle = parsed("ecdsa.pem")
        leaf, root = bundle.certificates
        broken = dataclasses.replace(
            leaf, signature=leaf.signature[:-1] + bytes([leaf.signature[-1] ^ 1])
        )
        result = crypto.verify_certificate(broken, root)
        self.assertEqual(result.status, "invalid")

    def test_tampered_pss_signature_is_invalid(self):
        bundle = parsed_data("pss.pem")
        leaf, root = bundle.certificates
        broken = dataclasses.replace(
            leaf, signature=leaf.signature[:-1] + bytes([leaf.signature[-1] ^ 1])
        )
        result = crypto.verify_certificate(broken, root)
        self.assertEqual(result.status, "invalid")

    def test_wrong_issuer_key_fails(self):
        bundle = parsed("clean.pem")
        leaf, intermediate, root = bundle.certificates
        result = crypto.verify_certificate(leaf, root)
        self.assertEqual(result.status, "invalid")
        self.assertIn("does not match", result.detail)

    def test_tampered_tbs_fails(self):
        bundle = parsed("clean.pem")
        leaf, intermediate, _root = bundle.certificates
        broken = dataclasses.replace(
            leaf, tbs_der=leaf.tbs_der[:-1] + bytes([leaf.tbs_der[-1] ^ 1])
        )
        self.assertEqual(crypto.verify_certificate(broken, intermediate).status, "invalid")

    def test_rsa_lengths_and_range(self):
        bundle = parsed("clean.pem")
        leaf, intermediate, _root = bundle.certificates
        short = dataclasses.replace(leaf, signature=leaf.signature[:-1])
        result = crypto.verify_certificate(short, intermediate)
        self.assertEqual(result.status, "invalid")
        self.assertIn("signature length 255 does not match RSA modulus size 256", result.detail)
        huge = dataclasses.replace(leaf, signature=b"\xff" * len(leaf.signature))
        result = crypto.verify_certificate(huge, intermediate)
        self.assertIn(result.status, ("invalid",))
        bad_key = dataclasses.replace(
            intermediate, public_key=dataclasses.replace(intermediate.public_key, rsa_modulus=0)
        )
        result = crypto.verify_certificate(leaf, bad_key)
        self.assertEqual(result.status, "invalid")
        self.assertIn("malformed", result.detail)

    def test_rsa_with_ec_key_is_invalid(self):
        rsa_leaf = parsed("clean.pem").certificates[0]
        ec_root = parsed("ecdsa.pem").certificates[1]
        result = crypto.verify_certificate(rsa_leaf, ec_root)
        self.assertEqual(result.status, "invalid")
        self.assertIn("requires an RSA issuer key", result.detail)

    def test_ecdsa_with_rsa_key_is_invalid(self):
        ec_leaf = parsed("ecdsa.pem").certificates[0]
        rsa_root = parsed("clean.pem").certificates[2]
        result = crypto.verify_certificate(ec_leaf, rsa_root)
        self.assertEqual(result.status, "invalid")
        self.assertIn("requires an EC issuer key", result.detail)

    def test_ecdsa_malformed_signatures(self):
        bundle = parsed("ecdsa.pem")
        leaf, root = bundle.certificates
        for signature in (
            b"",
            b"\x30\x00",
            b.octet(b"x"),
            b.seq(b.integer(1)),
            b.seq(b.integer(0), b.integer(2)),
            b.seq(b.integer(1), b.integer(0)),
            b.seq(b.integer(1), b.integer(2)) + b"\x00",
            b"\x30\x06\x02\x01\x80\x02\x01\x02",
        ):
            with self.subTest(signature=signature.hex()[:30]):
                broken = dataclasses.replace(leaf, signature=signature)
                result = crypto.verify_certificate(broken, root)
                self.assertEqual(result.status, "invalid")
                self.assertIn("ECDSA signature", result.detail)
        # r/s equal to or above the curve order are rejected, not crashed on.
        n = crypto.CURVES["P-256"][5]
        too_big = dataclasses.replace(leaf, signature=b.seq(b.integer(n), b.integer(1)))
        self.assertEqual(crypto.verify_certificate(too_big, root).status, "invalid")

    def test_ec_key_not_on_curve_is_invalid(self):
        bundle = parsed("ecdsa.pem")
        leaf, root = bundle.certificates
        bad_key = dataclasses.replace(
            root.public_key, ec_x=root.public_key.ec_x + 1, ec_y=root.public_key.ec_y
        )
        broken_root = dataclasses.replace(root, public_key=bad_key)
        result = crypto.verify_certificate(leaf, broken_root)
        self.assertEqual(result.status, "invalid")
        self.assertIn("not on the curve", result.detail)
        unknown_curve = dataclasses.replace(root.public_key, curve="P-999", ec_x=1, ec_y=1)
        result = crypto.verify_certificate(
            leaf, dataclasses.replace(root, public_key=unknown_curve)
        )
        self.assertEqual(result.status, "unsupported")
        self.assertIn("curve is not supported", result.detail)

    def test_unsupported_curve_is_reported(self):
        bundle = parsed("ecdsa.pem")
        leaf, root = bundle.certificates
        key = dataclasses.replace(root.public_key, curve=None)
        result = crypto.verify_certificate(leaf, dataclasses.replace(root, public_key=key))
        self.assertEqual(result.status, "unsupported")
        self.assertIn("curve is not supported", result.detail)


class PssTests(unittest.TestCase):
    def test_defaults_and_unsupported_parameters(self):
        bundle = parsed_data("pss.pem")
        leaf, root = bundle.certificates
        defaults = dataclasses.replace(
            leaf, pss_hash=None, pss_mgf_hash=None, pss_salt_length=None, pss_trailer_field=None
        )
        self.assertEqual(crypto.verify_certificate(defaults, root).status, "invalid")
        trailer = dataclasses.replace(leaf, pss_trailer_field=2)
        result = crypto.verify_certificate(trailer, root)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("trailer field", result.detail)
        bad_hash = dataclasses.replace(leaf, pss_hash="md2")
        result = crypto.verify_certificate(bad_hash, root)
        self.assertEqual(result.status, "unsupported")
        bad_mgf = dataclasses.replace(leaf, pss_mgf_hash="md2")
        self.assertEqual(crypto.verify_certificate(bad_mgf, root).status, "unsupported")
        big_salt = dataclasses.replace(leaf, pss_salt_length=500)
        self.assertEqual(crypto.verify_certificate(big_salt, root).status, "invalid")
        short_sig = dataclasses.replace(leaf, signature=leaf.signature[:-1])
        result = crypto.verify_certificate(short_sig, root)
        self.assertIn("signature length 255", result.detail)
        bad_key = dataclasses.replace(root.public_key, rsa_modulus=0)
        result = crypto.verify_certificate(leaf, dataclasses.replace(root, public_key=bad_key))
        self.assertEqual(result.status, "invalid")
        rsa_key = parsed("clean.pem").certificates[2].public_key
        leaf_ec = parsed("ecdsa.pem").certificates[0]
        result = crypto.verify_certificate(leaf_ec, dataclasses.replace(root, public_key=rsa_key))
        self.assertEqual(result.status, "invalid")
        # PSS signature with a non-RSA issuer is detected by key algorithm.
        ec_root = parsed("ecdsa.pem").certificates[1]
        result = crypto.verify_certificate(leaf, ec_root)
        self.assertEqual(result.status, "invalid")
        self.assertIn("requires an RSA issuer key", result.detail)

    def test_mgf1_lengths(self):
        self.assertEqual(len(crypto._mgf1(b"seed", 0, "sha256")), 0)
        self.assertEqual(len(crypto._mgf1(b"seed", 10, "sha256")), 10)
        self.assertEqual(len(crypto._mgf1(b"seed", 70, "sha256")), 70)
        first = crypto._mgf1(b"seed", 70, "sha256")
        self.assertEqual(first[:32], crypto._digest("sha256", b"seed" + (0).to_bytes(4, "big")))
        self.assertEqual(first[32:64], crypto._digest("sha256", b"seed" + (1).to_bytes(4, "big")))

    def test_digest_shortage_errors(self):
        bundle = parsed_data("pss.pem")
        leaf, root = bundle.certificates
        bad = dataclasses.replace(leaf, signature=b"\x00" * len(leaf.signature))
        self.assertEqual(crypto.verify_certificate(bad, root).status, "invalid")


class UnsupportedAlgorithmTests(unittest.TestCase):
    def cert(self, **options):
        options.setdefault("is_ca", True)
        options.setdefault("subject", (("CN", "Self"),))
        options.setdefault("issuer", (("CN", "Self"),))
        return parse_certificate(b.make_cert_der(**options), 0, 1)

    def test_ed25519_signature_is_unsupported(self):
        cert = self.cert(sig_alg="ed25519", key_alg="ed25519")
        self.assertEqual(cert.signature_algorithm, "Ed25519")
        result = crypto.verify_certificate(cert, cert)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("EdDSA", result.detail)

    def test_ed448_signature_is_unsupported(self):
        cert = self.cert(sig_alg="ed25519", key_alg="ed25519")
        cert = dataclasses.replace(cert, signature_oid="1.3.101.113")
        result = crypto.verify_certificate(cert, cert)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("EdDSA", result.detail)

    def test_dsa_signature_is_unsupported(self):
        cert = self.cert(sig_alg="dsa-sha1", key_alg="dsa")
        self.assertEqual(cert.signature_algorithm, "DSA-SHA1")
        self.assertTrue(cert.signature_weak)
        result = crypto.verify_certificate(cert, cert)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("DSA", result.detail)

    def test_unknown_signature_is_unsupported(self):
        cert = self.cert(sig_alg="rsa-sha256")
        cert = dataclasses.replace(cert, signature_oid="1.2.3.4.5")
        result = crypto.verify_certificate(cert, cert)
        self.assertEqual(result.status, "unsupported")
        self.assertIn("not supported", result.detail)

    def test_ecdsa_sha1_is_marked_weak_but_unsupported_verification_works_on_ecdsa_keys(self):
        cert = self.cert(sig_alg="ecdsa-sha1", key_alg="ec")
        self.assertTrue(cert.signature_weak)
        self.assertEqual(cert.signature_algorithm, "ECDSA-SHA1")

    def test_weak_flags_for_known_algorithms(self):
        for sig_alg, display, weak in (
            ("rsa-md2", "RSA-MD2", True),
            ("rsa-md5", "RSA-MD5", True),
            ("rsa-sha1", "RSA-SHA1", True),
            ("rsa-sha224", "RSA-SHA224", False),
            ("rsa-sha256", "RSA-SHA256", False),
            ("rsa-sha384", "RSA-SHA384", False),
            ("rsa-sha512", "RSA-SHA512", False),
            ("ecdsa-sha1", "ECDSA-SHA1", True),
            ("ecdsa-sha384", "ECDSA-SHA384", False),
        ):
            with self.subTest(sig_alg=sig_alg):
                cert = parse_certificate(b.make_cert_der(sig_alg=sig_alg), 0, 1)
                self.assertEqual(cert.signature_algorithm, display)
                self.assertEqual(cert.signature_weak, weak)

    def test_oids_helpers(self):
        for oid_value, (display, hash_name) in RSA_PKCS1_SIGNATURES.items():
            self.assertEqual(signature_display(oid_value), display)
            self.assertEqual(signature_hash(oid_value), hash_name)
        for oid_value, (display, hash_name) in ECDSA_SIGNATURES.items():
            self.assertEqual(signature_display(oid_value), display)
            self.assertEqual(signature_hash(oid_value), hash_name)
        self.assertEqual(signature_display("1.2.3"), "OID 1.2.3")
        self.assertIsNone(signature_hash("1.2.3"))
        self.assertTrue(signature_is_weak("1.2.840.113549.1.1.5"))
        self.assertTrue(signature_is_weak("1.2.3", "md5"))
        self.assertFalse(signature_is_weak("1.2.840.113549.1.1.11"))
        self.assertFalse(signature_is_weak("1.2.3", "sha256"))


class CurveMathTests(unittest.TestCase):
    def test_points_on_each_curve(self):
        for curve_name in ("P-256", "P-384", "P-521"):
            with self.subTest(curve=curve_name):
                p, a, _b, gx, gy, _n, size = crypto.CURVES[curve_name]
                self.assertTrue(crypto.is_ec_point_on_curve(curve_name, gx, gy))
                self.assertFalse(crypto.is_ec_point_on_curve(curve_name, gx, gy + 1))
                self.assertFalse(crypto.is_ec_point_on_curve(curve_name, -1, gy))
                self.assertFalse(crypto.is_ec_point_on_curve(curve_name, gx, p))
                self.assertEqual(len(gy.to_bytes(size, "big")), size)
        self.assertFalse(crypto.is_ec_point_on_curve("P-999", 1, 1))

    def test_point_add_and_mul(self):
        p, a, _b, gx, gy, n, _size = crypto.CURVES["P-256"]
        self.assertIsNone(crypto._point_add(None, None, p, a))
        self.assertEqual(crypto._point_add(None, (gx, gy), p, a), (gx, gy))
        self.assertEqual(crypto._point_add((gx, gy), None, p, a), (gx, gy))
        self.assertIsNone(crypto._point_add((gx, gy), (gx, (p - gy) % p), p, a))
        doubled = crypto._point_add((gx, gy), (gx, gy), p, a)
        self.assertTrue(crypto.is_ec_point_on_curve("P-256", *doubled))
        tripled = crypto._point_add(doubled, (gx, gy), p, a)
        self.assertEqual(crypto._point_mul(3, (gx, gy), p, a), tripled)
        self.assertIsNone(crypto._point_mul(n, (gx, gy), p, a))
        self.assertIsNone(crypto._point_mul(0, (gx, gy), p, a))
        two = crypto._point_mul(2, (gx, gy), p, a)
        self.assertEqual(crypto._point_mul(n - 1, (gx, gy), p, a), (gx, (p - gy) % p))
        self.assertEqual(
            crypto._point_add(two, crypto._point_mul(n - 2, (gx, gy), p, a), p, a), None
        )

    def test_ecdsa_decoder(self):
        n = crypto.CURVES["P-256"][5]
        self.assertEqual(
            crypto._decode_ecdsa_signature(b.seq(b.integer(2), b.integer(3)), n), (2, 3)
        )
        for raw in (
            b"",
            b"\x04\x01\x02",
            b.seq(b.integer(2)),
            b.seq(b.integer(1), b.integer(2), b.integer(3)),
        ):
            self.assertIsNone(crypto._decode_ecdsa_signature(raw, n))

    def test_digest_info_table(self):
        for name in ("md5", "sha1", "sha224", "sha256", "sha384", "sha512"):
            self.assertIn(name, crypto.RSA_DIGEST_INFO)
            self.assertIn(name, crypto.HASH_NAMES_ALLOWED)
        self.assertEqual(crypto._digest("sha256", b"abc").hex()[:16], "ba7816bf8f01cfea")


if __name__ == "__main__":
    unittest.main()
