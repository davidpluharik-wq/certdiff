"""Offline signature verification for RSA (PKCS#1 v1.5 and PSS) and ECDSA."""

from __future__ import annotations

import hashlib
import hmac
from typing import Dict, Optional, Tuple

from certdiff.asn1 import DerError, children, decode_integer, expect_tag, parse_der_exact
from certdiff.model import Certificate, PublicKey, VerifyResult
from certdiff.oids import (
    ECDSA_SIGNATURES,
    RSA_PKCS1_SIGNATURES,
    RSA_PSS_OID,
)

# (p, a, b, Gx, Gy, n, coordinate size in bytes)
Curve = Tuple[int, int, int, int, int, int, int]


def _hex(value: str) -> int:
    return int(value.replace(" ", "").replace("\n", ""), 16)


CURVES: Dict[str, Curve] = {
    "P-256": (
        _hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF"),
        _hex("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC"),
        _hex("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B"),
        _hex("6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"),
        _hex("4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5"),
        _hex("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551"),
        32,
    ),
    "P-384": (
        _hex(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
            "FFFFFFFF0000000000000000FFFFFFFF"
        ),
        _hex(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
            "FFFFFFFF0000000000000000FFFFFFFC"
        ),
        _hex(
            "B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875A"
            "C656398D8A2ED19D2A85C8EDD3EC2AEF"
        ),
        _hex(
            "AA87CA22BE8B05378EB1C71EF320AD746E1D3B628BA79B9859F741E082542A38"
            "5502F25DBF55296C3A545E3872760AB7"
        ),
        _hex(
            "3617DE4A96262C6F5D9E98BF9292DC29F8F41DBD289A147CE9DA3113B5F0B8C0"
            "0A60B1CE1D7E819D7A431D7C90EA0E5F"
        ),
        _hex(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF"
            "581A0DB248B0A77AECEC196ACCC52973"
        ),
        48,
    ),
    "P-521": (
        (1 << 521) - 1,
        ((1 << 521) - 1) - 3,
        _hex(
            "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF1"
            "09E156193951EC7E937B1652C0BD3BB1BF073573DF883D2C34F1EF451FD46B50"
            "3F00"
        ),
        _hex(
            "00C6858E06B70404E9CD9E3ECB662395B4429C648139053FB521F828AF606B4D"
            "3DBAA14B5E77EFE75928FE1DC127A2FFA8DE3348B3C1856A429BF97E7E31C2E5"
            "BD66"
        ),
        _hex(
            "011839296A789A3BC0045C8A5FB42C7D1BD998F54449579B446817AFBD17273E"
            "662C97EE72995EF42640C550B9013FAD0761353C7086A272C24088BE94769FD1"
            "6650"
        ),
        _hex(
            "01FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
            "FA51868783BF2F966B7FCC0148F709A5D03BB5C9B8899C47AEBB6FB71E913864"
            "09"
        ),
        66,
    ),
}

RSA_DIGEST_INFO: Dict[str, bytes] = {
    "md5": bytes.fromhex("3020300c06082a864886f70d020505000410"),
    "sha1": bytes.fromhex("3021300906052b0e03021a05000414"),
    "sha224": bytes.fromhex("302d300d06096086480165030402040500041c"),
    "sha256": bytes.fromhex("3031300d060960864801650304020105000420"),
    "sha384": bytes.fromhex("3041300d060960864801650304020205000430"),
    "sha512": bytes.fromhex("3051300d060960864801650304020305000440"),
}

HASH_NAMES_ALLOWED = {"md5", "sha1", "sha224", "sha256", "sha384", "sha512"}


def is_ec_point_on_curve(curve_name: str, x: int, y: int) -> bool:
    curve = CURVES.get(curve_name)
    if curve is None:
        return False
    p, a, b, _gx, _gy, _n, _size = curve
    if not (0 <= x < p and 0 <= y < p):
        return False
    return (y * y - (x * x * x + a * x + b)) % p == 0


def _digest(hash_name: str, data: bytes) -> bytes:
    return hashlib.new(hash_name, data).digest()


def _verify_rsa_pkcs1(cert: Certificate, key: PublicKey, hash_name: str) -> VerifyResult:
    if hash_name not in RSA_DIGEST_INFO or hash_name not in HASH_NAMES_ALLOWED:
        return VerifyResult("unsupported", "hash {} is not supported".format(hash_name))
    n = key.rsa_modulus
    e = key.rsa_exponent
    if n <= 0 or e <= 0:
        return VerifyResult("invalid", "issuer RSA key is malformed")
    size = (n.bit_length() + 7) // 8
    signature = cert.signature
    if len(signature) != size:
        return VerifyResult(
            "invalid",
            "signature length {} does not match RSA modulus size {}".format(len(signature), size),
        )
    signature_int = int.from_bytes(signature, "big")
    if signature_int >= n:
        return VerifyResult("invalid", "signature integer is not smaller than the RSA modulus")
    em = pow(signature_int, e, n).to_bytes(size, "big")
    try:
        digest = _digest(hash_name, cert.tbs_der)
    except (ValueError, TypeError) as exc:
        return VerifyResult("unsupported", str(exc))
    suffix = RSA_DIGEST_INFO[hash_name] + digest
    padding_length = size - len(suffix) - 3
    if padding_length < 8:
        return VerifyResult("invalid", "RSA modulus is too small for the digest")
    expected = b"\x00\x01" + b"\xff" * padding_length + b"\x00" + suffix
    if not hmac.compare_digest(em, expected):
        return VerifyResult("invalid", "RSA PKCS#1 v1.5 signature does not match the certificate")
    return VerifyResult("ok", "verified with RSA PKCS#1 v1.5 ({})".format(hash_name))


def _mgf1(seed: bytes, length: int, hash_name: str) -> bytes:
    output = bytearray()
    counter = 0
    while len(output) < length:
        output.extend(_digest(hash_name, seed + counter.to_bytes(4, "big")))
        counter += 1
    return bytes(output[:length])


def _verify_rsa_pss(cert: Certificate, key: PublicKey) -> VerifyResult:
    hash_name = cert.pss_hash or "sha1"
    mgf_hash = cert.pss_mgf_hash or "sha1"
    salt_length = cert.pss_salt_length if cert.pss_salt_length is not None else 20
    trailer = cert.pss_trailer_field if cert.pss_trailer_field is not None else 1
    if hash_name not in HASH_NAMES_ALLOWED or mgf_hash not in HASH_NAMES_ALLOWED:
        return VerifyResult("unsupported", "RSA-PSS hash parameters are not supported")
    if trailer != 1:
        return VerifyResult(
            "unsupported", "RSA-PSS trailer field {} is not supported".format(trailer)
        )
    n = key.rsa_modulus
    e = key.rsa_exponent
    if n <= 0 or e <= 0:
        return VerifyResult("invalid", "issuer RSA key is malformed")
    mod_bits = n.bit_length()
    k = (mod_bits + 7) // 8
    em_bits = mod_bits - 1
    em_len = (em_bits + 7) // 8
    signature = cert.signature
    if len(signature) != k:
        return VerifyResult(
            "invalid",
            "signature length {} does not match RSA modulus size {}".format(len(signature), k),
        )
    signature_int = int.from_bytes(signature, "big")
    if signature_int >= n:
        return VerifyResult("invalid", "signature integer is not smaller than the RSA modulus")
    em = pow(signature_int, e, n).to_bytes(k, "big")
    if k > em_len:
        if em[0] != 0:
            return VerifyResult("invalid", "RSA-PSS encoded message has a non-zero leading byte")
        em = em[1:]
    try:
        m_hash = _digest(hash_name, cert.tbs_der)
    except (ValueError, TypeError) as exc:
        return VerifyResult("unsupported", str(exc))
    h_len = len(m_hash)
    if em_len < h_len + salt_length + 2:
        return VerifyResult("invalid", "RSA-PSS salt length is too large for the modulus")
    if em[-1] != 0xBC:
        return VerifyResult("invalid", "RSA-PSS encoded message has the wrong trailer byte")
    masked_db = em[: em_len - h_len - 1]
    h_value = em[em_len - h_len - 1 : em_len - 1]
    unused_bits = 8 * em_len - em_bits
    if unused_bits and masked_db and masked_db[0] & (0xFF << (8 - unused_bits)):
        return VerifyResult("invalid", "RSA-PSS encoded message has non-zero leading bits")
    db_mask = _mgf1(h_value, len(masked_db), mgf_hash)
    db = bytearray(a ^ b for a, b in zip(masked_db, db_mask))
    if unused_bits and db:
        db[0] &= 0xFF >> unused_bits
    ps_len = em_len - h_len - salt_length - 2
    expected_prefix = b"\x00" * ps_len + b"\x01"
    if bytes(db[: ps_len + 1]) != expected_prefix:
        return VerifyResult("invalid", "RSA-PSS padding is malformed")
    salt = bytes(db[len(db) - salt_length :]) if salt_length else b""
    m_prime = b"\x00" * 8 + m_hash + salt
    h_prime = _digest(hash_name, m_prime)
    if not hmac.compare_digest(h_value, h_prime):
        return VerifyResult("invalid", "RSA-PSS hash does not match the certificate")
    return VerifyResult("ok", "verified with RSA-PSS ({})".format(hash_name))


def _point_add(
    first: Optional[Tuple[int, int]],
    second: Optional[Tuple[int, int]],
    p: int,
    a: int,
) -> Optional[Tuple[int, int]]:
    if first is None:
        return second
    if second is None:
        return first
    x1, y1 = first
    x2, y2 = second
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        slope = (3 * x1 * x1 + a) * pow(2 * y1 % p, -1, p) % p
    else:
        slope = (y2 - y1) * pow((x2 - x1) % p, -1, p) % p
    x3 = (slope * slope - x1 - x2) % p
    y3 = (slope * (x1 - x3) - y1) % p
    return x3, y3


def _point_mul(scalar: int, point: Tuple[int, int], p: int, a: int) -> Optional[Tuple[int, int]]:
    result: Optional[Tuple[int, int]] = None
    addend: Optional[Tuple[int, int]] = point
    while scalar:
        if scalar & 1:
            result = _point_add(result, addend, p, a)
        addend = _point_add(addend, addend, p, a)
        scalar >>= 1
    return result


def _decode_ecdsa_signature(signature: bytes, n: int) -> Optional[Tuple[int, int]]:
    try:
        node = parse_der_exact(signature)
        if node.tag != 0x30:
            return None
        parts = children(node)
        if len(parts) != 2:
            return None
        expect_tag(parts[0], 0x02, "INTEGER")
        expect_tag(parts[1], 0x02, "INTEGER")
        r = decode_integer(parts[0])
        s = decode_integer(parts[1])
    except DerError:
        return None
    if not (1 <= r < n and 1 <= s < n):
        return None
    return r, s


def _verify_ecdsa(cert: Certificate, key: PublicKey, hash_name: str) -> VerifyResult:
    if not key.curve or key.curve not in CURVES:
        return VerifyResult("unsupported", "issuer EC curve is not supported")
    curve = CURVES[key.curve]
    p, a, _b, gx, gy, n, _size = curve
    if not is_ec_point_on_curve(key.curve, key.ec_x, key.ec_y):
        return VerifyResult("invalid", "issuer EC public key is not on the curve")
    pair = _decode_ecdsa_signature(cert.signature, n)
    if pair is None:
        return VerifyResult("invalid", "ECDSA signature is not a valid DER sequence of r and s")
    r, s = pair
    try:
        digest = _digest(hash_name, cert.tbs_der)
    except (ValueError, TypeError) as exc:
        return VerifyResult("unsupported", str(exc))
    z = int.from_bytes(digest, "big")
    excess = len(digest) * 8 - n.bit_length()
    if excess > 0:
        z >>= excess
    w = pow(s, -1, n)
    u1 = z * w % n
    u2 = r * w % n
    p1 = _point_mul(u1, (gx, gy), p, a)
    p2 = _point_mul(u2, (key.ec_x, key.ec_y), p, a)
    point = _point_add(p1, p2, p, a)
    if point is None:
        return VerifyResult("invalid", "ECDSA signature point is at infinity")
    if point[0] % n != r:
        return VerifyResult("invalid", "ECDSA signature does not match the certificate")
    return VerifyResult("ok", "verified with ECDSA ({})".format(hash_name))


def verify_certificate(child: Certificate, issuer: Certificate) -> VerifyResult:
    """Verify ``child``'s signature using ``issuer``'s public key."""
    oid = child.signature_oid
    key = issuer.public_key
    if oid == RSA_PSS_OID:
        if key.algorithm != "RSA":
            return VerifyResult("invalid", "RSA-PSS signature requires an RSA issuer key")
        return _verify_rsa_pss(child, key)
    if oid in RSA_PKCS1_SIGNATURES:
        if key.algorithm != "RSA":
            return VerifyResult("invalid", "RSA signature requires an RSA issuer key")
        hash_name = child.signature_hash or RSA_PKCS1_SIGNATURES[oid][1]
        return _verify_rsa_pkcs1(child, key, hash_name)
    if oid == "1.2.840.113549.1.1.14":
        if key.algorithm != "RSA":
            return VerifyResult("invalid", "RSA signature requires an RSA issuer key")
        return _verify_rsa_pkcs1(child, key, "sha224")
    if oid in ECDSA_SIGNATURES:
        if key.algorithm != "EC":
            return VerifyResult("invalid", "ECDSA signature requires an EC issuer key")
        return _verify_ecdsa(child, key, ECDSA_SIGNATURES[oid][1])
    if oid in ("1.3.101.112", "1.3.101.113"):
        return VerifyResult("unsupported", "EdDSA signature verification is not implemented")
    if oid in ("1.2.840.10040.4.3", "2.16.840.1.101.3.4.3.1", "2.16.840.1.101.3.4.3.2"):
        return VerifyResult("unsupported", "DSA signature verification is not implemented")
    return VerifyResult("unsupported", "signature algorithm {} is not supported".format(oid))
