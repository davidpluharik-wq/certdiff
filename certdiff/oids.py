"""Object identifiers and display names used by certdiff."""

from __future__ import annotations

from typing import Dict, Optional, Tuple

# Signature algorithms for PKCS#1 v1.5 RSA: OID -> (display, hash name).
RSA_PKCS1_SIGNATURES: Dict[str, Tuple[str, str]] = {
    "1.2.840.113549.1.1.4": ("RSA-MD5", "md5"),
    "1.2.840.113549.1.1.5": ("RSA-SHA1", "sha1"),
    "1.2.840.113549.1.1.11": ("RSA-SHA256", "sha256"),
    "1.2.840.113549.1.1.12": ("RSA-SHA384", "sha384"),
    "1.2.840.113549.1.1.13": ("RSA-SHA512", "sha512"),
}

# ECDSA signature algorithms: OID -> (display, hash name).
ECDSA_SIGNATURES: Dict[str, Tuple[str, str]] = {
    "1.2.840.10045.4.1": ("ECDSA-SHA1", "sha1"),
    "1.2.840.10045.4.3.2": ("ECDSA-SHA256", "sha256"),
    "1.2.840.10045.4.3.3": ("ECDSA-SHA384", "sha384"),
    "1.2.840.10045.4.3.4": ("ECDSA-SHA512", "sha512"),
}

RSA_PSS_OID = "1.2.840.113549.1.1.10"

OTHER_SIGNATURE_NAMES: Dict[str, str] = {
    "1.2.840.113549.1.1.2": "RSA-MD2",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.113549.1.1.14": "RSA-SHA224",
    "1.2.840.10040.4.3": "DSA-SHA1",
    "2.16.840.1.101.3.4.3.1": "DSA-SHA224",
    "2.16.840.1.101.3.4.3.2": "DSA-SHA256",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}

WEAK_HASHES = {"md2", "md5", "sha1"}
BROKEN_HASHES = {"md2", "md5"}

HASH_OIDS: Dict[str, str] = {
    "1.2.840.113549.2.5": "md5",
    "1.3.14.3.2.26": "sha1",
    "2.16.840.1.101.3.4.2.1": "sha256",
    "2.16.840.1.101.3.4.2.2": "sha384",
    "2.16.840.1.101.3.4.2.3": "sha512",
}

HASH_NAMES: Dict[str, str] = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
}

# Public key algorithms.
OID_RSA = "1.2.840.113549.1.1.1"
OID_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
OID_DSA = "1.2.840.10040.4.1"
OID_ED25519 = "1.3.101.112"
OID_ED448 = "1.3.101.113"

CURVE_OIDS: Dict[str, str] = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}

# X.509 extension OIDs.
OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_SUBJECT_ALT_NAME = "2.5.29.17"
OID_SUBJECT_KEY_ID = "2.5.29.14"
OID_AUTHORITY_KEY_ID = "2.5.29.35"

EXTENSION_NAMES: Dict[str, str] = {
    OID_BASIC_CONSTRAINTS: "basicConstraints",
    OID_KEY_USAGE: "keyUsage",
    OID_EXT_KEY_USAGE: "extKeyUsage",
    OID_SUBJECT_ALT_NAME: "subjectAltName",
    OID_SUBJECT_KEY_ID: "subjectKeyIdentifier",
    OID_AUTHORITY_KEY_ID: "authorityKeyIdentifier",
    "2.5.29.31": "cRLDistributionPoints",
    "2.5.29.32": "certificatePolicies",
    "2.5.29.30": "nameConstraints",
    "2.5.29.36": "policyConstraints",
    "2.5.29.33": "policyMappings",
    "2.5.29.46": "freshestCRL",
    "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.5.5.7.1.24": "tlsFeature",
}

KEY_USAGE_NAMES: Tuple[str, ...] = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)

EXTENDED_KEY_USAGE_NAMES: Dict[str, str] = {
    "2.5.29.37.0": "anyExtendedKeyUsage",
    "1.3.6.1.5.5.7.3.1": "serverAuth",
    "1.3.6.1.5.5.7.3.2": "clientAuth",
    "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection",
    "1.3.6.1.5.5.7.3.8": "timeStamping",
    "1.3.6.1.5.5.7.3.9": "OCSP Signing",
}

# Attribute type OIDs and their short labels in distinguished names.
ATTRIBUTE_NAMES: Dict[str, str] = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.9.1": "emailAddress",
    "0.9.2342.19200300.100.1.25": "DC",
    "2.5.4.15": "businessCategory",
    "2.5.4.12": "title",
    "2.5.4.43": "initials",
    "2.5.4.4": "SN",
    "2.5.4.42": "GN",
}

OID_COMMON_NAME = "2.5.4.3"


def signature_display(oid: str) -> str:
    """Return the friendly name of a signature algorithm OID."""
    if oid in RSA_PKCS1_SIGNATURES:
        return RSA_PKCS1_SIGNATURES[oid][0]
    if oid in ECDSA_SIGNATURES:
        return ECDSA_SIGNATURES[oid][0]
    return OTHER_SIGNATURE_NAMES.get(oid, "OID " + oid)


def signature_hash(oid: str) -> Optional[str]:
    """Return the hash name for a supported PKCS#1 v1.5 or ECDSA OID."""
    if oid in RSA_PKCS1_SIGNATURES:
        return RSA_PKCS1_SIGNATURES[oid][1]
    if oid in ECDSA_SIGNATURES:
        return ECDSA_SIGNATURES[oid][1]
    return None


def signature_is_weak(oid: str, hash_name: Optional[str] = None) -> bool:
    """Whether a signature algorithm uses a broken or deprecated hash."""
    digest = hash_name if hash_name is not None else signature_hash(oid)
    return digest in WEAK_HASHES
