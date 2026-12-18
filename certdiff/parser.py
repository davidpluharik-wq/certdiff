"""PEM block scanning and X.509 certificate parsing."""

from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from certdiff.asn1 import (
    TAG_BIT_STRING,
    TAG_BOOLEAN,
    TAG_INTEGER,
    TAG_OCTET_STRING,
    TAG_OID,
    TAG_SEQUENCE,
    TAG_SET,
    DerError,
    Node,
    bit_string_bits,
    children,
    context_node,
    decode_bit_string,
    decode_boolean,
    decode_integer,
    decode_octet_string,
    decode_oid,
    decode_string,
    decode_time,
    expect_tag,
    parse_der_exact,
)
from certdiff.crypto import CURVES, is_ec_point_on_curve
from certdiff.errors import InputError
from certdiff.model import (
    Bundle,
    Certificate,
    Extension,
    Name,
    ParseProblem,
    PublicKey,
)
from certdiff.oids import (
    ATTRIBUTE_NAMES,
    CURVE_OIDS,
    ECDSA_SIGNATURES,
    EXTENDED_KEY_USAGE_NAMES,
    EXTENSION_NAMES,
    HASH_NAMES,
    HASH_OIDS,
    KEY_USAGE_NAMES,
    OID_AUTHORITY_KEY_ID,
    OID_BASIC_CONSTRAINTS,
    OID_DSA,
    OID_EC_PUBLIC_KEY,
    OID_ED448,
    OID_ED25519,
    OID_EXT_KEY_USAGE,
    OID_KEY_USAGE,
    OID_RSA,
    OID_SUBJECT_ALT_NAME,
    OID_SUBJECT_KEY_ID,
    OTHER_SIGNATURE_NAMES,
    RSA_PKCS1_SIGNATURES,
    RSA_PSS_OID,
    WEAK_HASHES,
    signature_hash,
)

BEGIN_RE = re.compile(r"^-----BEGIN ([A-Z0-9 ]+)-----$")
END_RE = re.compile(r"^-----END ([A-Z0-9 ]+)-----$")
BASE64_RE = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")
CERTIFICATE_LABEL = "CERTIFICATE"
MGF1_OID = "1.2.840.113549.1.1.8"

SignatureInfo = Tuple[
    str,
    str,
    Optional[str],
    Optional[str],
    Optional[str],
    Optional[int],
    Optional[int],
    bool,
]


def read_bundle_file(path: str) -> str:
    """Read a UTF-8 PEM bundle from disk, raising InputError with context."""
    target = Path(path)
    try:
        data = target.read_bytes()
    except IsADirectoryError as exc:
        raise InputError("cannot read {}: is a directory".format(path)) from exc
    except FileNotFoundError as exc:
        raise InputError("cannot read {}: no such file or directory".format(path)) from exc
    except PermissionError as exc:
        raise InputError("cannot read {}: permission denied".format(path)) from exc
    except OSError as exc:
        raise InputError("cannot read {}: {}".format(path, exc.strerror or exc)) from exc
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError("{} is not valid UTF-8".format(path)) from exc


def _hash_from_algorithm_identifier(node: Node) -> str:
    if node.tag != TAG_SEQUENCE:
        raise DerError("hash algorithm identifier is not a SEQUENCE")
    parts = children(node)
    if not parts or parts[0].tag != TAG_OID:
        raise DerError("hash algorithm identifier has no OID")
    oid = decode_oid(parts[0])
    name = HASH_OIDS.get(oid)
    if name is None:
        raise DerError("unsupported hash algorithm OID {}".format(oid))
    if len(parts) > 2:
        raise DerError("hash algorithm identifier has extra elements")
    return name


def _parse_pss_parameters(node: Node) -> Tuple[str, str, int, int]:
    if node.tag != TAG_SEQUENCE:
        raise DerError("RSA-PSS parameters are not a SEQUENCE")
    hash_name = "sha1"
    mgf_hash = "sha1"
    salt_length = 20
    trailer = 1
    seen = set()
    for item in children(node):
        if item.tag == 0xA0:
            if "hash" in seen:
                raise DerError("duplicate RSA-PSS hashAlgorithm")
            seen.add("hash")
            inner = context_node(item, 0)
            if inner is None:
                raise DerError("malformed RSA-PSS hashAlgorithm")
            hash_name = _hash_from_algorithm_identifier(inner)
        elif item.tag == 0xA1:
            if "mgf" in seen:
                raise DerError("duplicate RSA-PSS maskGenAlgorithm")
            seen.add("mgf")
            inner = context_node(item, 1)
            if inner is None or inner.tag != TAG_SEQUENCE:
                raise DerError("malformed RSA-PSS maskGenAlgorithm")
            parts = children(inner)
            if len(parts) != 2 or parts[0].tag != TAG_OID:
                raise DerError("malformed RSA-PSS maskGenAlgorithm")
            if decode_oid(parts[0]) != MGF1_OID:
                raise DerError("RSA-PSS only supports MGF1")
            mgf_hash = _hash_from_algorithm_identifier(parts[1])
        elif item.tag == 0xA2:
            if "salt" in seen:
                raise DerError("duplicate RSA-PSS saltLength")
            seen.add("salt")
            inner = context_node(item, 2)
            if inner is None:
                raise DerError("malformed RSA-PSS saltLength")
            salt_length = decode_integer(inner)
        elif item.tag == 0xA3:
            if "trailer" in seen:
                raise DerError("duplicate RSA-PSS trailerField")
            seen.add("trailer")
            inner = context_node(item, 3)
            if inner is None:
                raise DerError("malformed RSA-PSS trailerField")
            trailer = decode_integer(inner)
        else:
            raise DerError("unexpected RSA-PSS parameter tag 0x{:02x}".format(item.tag))
    return hash_name, mgf_hash, salt_length, trailer


def parse_algorithm_identifier(node: Node) -> SignatureInfo:
    """Parse a signature AlgorithmIdentifier into display and hash details."""
    if node.tag != TAG_SEQUENCE:
        raise DerError("signature AlgorithmIdentifier is not a SEQUENCE")
    parts = children(node)
    if not parts or parts[0].tag != TAG_OID:
        raise DerError("signature AlgorithmIdentifier has no OID")
    if len(parts) > 2:
        raise DerError("signature AlgorithmIdentifier has too many elements")
    oid = decode_oid(parts[0])
    if oid == RSA_PSS_OID:
        pss_hash = "sha1"
        pss_mgf = "sha1"
        pss_salt: Optional[int] = 20
        pss_trailer: Optional[int] = 1
        if len(parts) == 2:
            pss_hash, pss_mgf, salt, pss_trailer = _parse_pss_parameters(parts[1])
            pss_salt = salt
        display = "RSA-PSS-" + HASH_NAMES.get(pss_hash, pss_hash.upper()).replace("-", "")
        weak = pss_hash in WEAK_HASHES
        return oid, display, pss_hash, pss_hash, pss_mgf, pss_salt, pss_trailer, weak
    if oid in RSA_PKCS1_SIGNATURES:
        display, hash_name = RSA_PKCS1_SIGNATURES[oid]
        if len(parts) == 2:
            expect_tag(parts[1], 0x05, "NULL")
            if parts[1].content:
                raise DerError("NULL algorithm parameters must be empty")
        return oid, display, hash_name, None, None, None, None, hash_name in WEAK_HASHES
    if oid in ECDSA_SIGNATURES:
        display, hash_name = ECDSA_SIGNATURES[oid]
        if len(parts) != 1:
            raise DerError("ECDSA AlgorithmIdentifier must not have parameters")
        return oid, display, hash_name, None, None, None, None, hash_name in WEAK_HASHES
    display = OTHER_SIGNATURE_NAMES.get(oid, "OID " + oid)
    hash_name = signature_hash(oid)
    if oid == "1.2.840.113549.1.1.2":
        hash_name = "md2"
    elif oid == "1.2.840.113549.1.1.14":
        hash_name = "sha224"
    elif oid == "1.2.840.10040.4.3":
        hash_name = "sha1"
    elif oid == "2.16.840.1.101.3.4.3.1":
        hash_name = "sha224"
    elif oid == "2.16.840.1.101.3.4.3.2":
        hash_name = "sha256"
    weak = hash_name in WEAK_HASHES
    return oid, display, hash_name, None, None, None, None, weak


def parse_name(node: Node) -> Name:
    """Parse an X.509 Name (RDNSequence)."""
    if node.tag != TAG_SEQUENCE:
        raise DerError("Name is not a SEQUENCE")
    rdns: List[Tuple[Tuple[str, str], ...]] = []
    for rdn_node in children(node):
        if rdn_node.tag != TAG_SET:
            raise DerError("RDN is not a SET")
        attributes: List[Tuple[str, str]] = []
        for attribute_node in children(rdn_node):
            if attribute_node.tag != TAG_SEQUENCE:
                raise DerError("AttributeTypeAndValue is not a SEQUENCE")
            parts = children(attribute_node)
            if len(parts) != 2:
                raise DerError("AttributeTypeAndValue must have two elements")
            if parts[0].tag != TAG_OID:
                raise DerError("attribute type is not an OID")
            oid = decode_oid(parts[0])
            value = decode_string(parts[1])
            attributes.append((oid, value))
        if not attributes:
            raise DerError("empty relative distinguished name")
        rdns.append(tuple(attributes))
    return Name(tuple(rdns))


def _parse_rsa_key(node: Node) -> PublicKey:
    inner = parse_der_exact(node.content)
    if inner.tag != TAG_SEQUENCE:
        raise DerError("RSA public key is not a SEQUENCE")
    parts = children(inner)
    if len(parts) != 2:
        raise DerError("RSA public key must contain modulus and exponent")
    modulus = decode_integer(parts[0])
    exponent = decode_integer(parts[1])
    if modulus <= 0:
        raise DerError("RSA modulus must be positive")
    if exponent < 3 or exponent % 2 == 0:
        raise DerError("RSA public exponent must be an odd integer >= 3")
    return PublicKey(
        oid=OID_RSA,
        algorithm="RSA",
        bits=modulus.bit_length(),
        rsa_modulus=modulus,
        rsa_exponent=exponent,
    )


def _parse_ec_key(alg_parts: List[Node], payload: bytes) -> PublicKey:
    if len(alg_parts) != 2 or alg_parts[1].tag != TAG_OID:
        raise DerError("EC public key is missing a named curve")
    curve_oid = decode_oid(alg_parts[1])
    curve_name = CURVE_OIDS.get(curve_oid)
    if curve_name is None:
        return PublicKey(
            oid=OID_EC_PUBLIC_KEY,
            algorithm="EC",
            bits=None,
            curve=None,
            curve_oid=curve_oid,
        )
    curve = CURVES[curve_name]
    size = curve[6]
    if len(payload) != 1 + 2 * size or payload[0] != 0x04:
        raise DerError("unsupported EC point encoding for {}".format(curve_name))
    x = int.from_bytes(payload[1 : 1 + size], "big")
    y = int.from_bytes(payload[1 + size :], "big")
    if not is_ec_point_on_curve(curve_name, x, y):
        raise DerError("EC public key is not on curve {}".format(curve_name))
    return PublicKey(
        oid=OID_EC_PUBLIC_KEY,
        algorithm="EC",
        bits=curve[5].bit_length(),
        curve=curve_name,
        curve_oid=curve_oid,
        ec_x=x,
        ec_y=y,
    )


def parse_public_key(node: Node) -> PublicKey:
    """Parse SubjectPublicKeyInfo."""
    if node.tag != TAG_SEQUENCE:
        raise DerError("SubjectPublicKeyInfo is not a SEQUENCE")
    parts = children(node)
    if len(parts) != 2:
        raise DerError("SubjectPublicKeyInfo must have two elements")
    if parts[0].tag != TAG_SEQUENCE:
        raise DerError("public key AlgorithmIdentifier is not a SEQUENCE")
    alg_parts = children(parts[0])
    if not alg_parts or alg_parts[0].tag != TAG_OID:
        raise DerError("public key AlgorithmIdentifier has no OID")
    key_oid = decode_oid(alg_parts[0])
    payload, unused = decode_bit_string(parts[1])
    if unused:
        raise DerError("public key BIT STRING has unused bits")
    if key_oid == OID_RSA:
        if len(alg_parts) == 2:
            expect_tag(alg_parts[1], 0x05, "NULL")
            if alg_parts[1].content:
                raise DerError("RSA algorithm NULL parameters must be empty")
        elif len(alg_parts) > 2:
            raise DerError("RSA AlgorithmIdentifier has extra elements")
        inner = Node(TAG_OCTET_STRING, payload, b"", 0)
        return _parse_rsa_key(inner)
    if key_oid == OID_EC_PUBLIC_KEY:
        return _parse_ec_key(alg_parts, payload)
    if key_oid == OID_ED25519:
        if len(payload) != 32:
            raise DerError("Ed25519 public key must be 32 bytes")
        return PublicKey(oid=key_oid, algorithm="Ed25519", bits=256)
    if key_oid == OID_ED448:
        if len(payload) != 57:
            raise DerError("Ed448 public key must be 57 bytes")
        return PublicKey(oid=key_oid, algorithm="Ed448", bits=448)
    if key_oid == OID_DSA:
        bits: Optional[int] = None
        if len(alg_parts) == 2 and alg_parts[1].tag == TAG_SEQUENCE:
            params = children(alg_parts[1])
            if params:
                bits = decode_integer(params[0]).bit_length()
        y_node = parse_der_exact(payload)
        decode_integer(y_node)
        return PublicKey(oid=key_oid, algorithm="DSA", bits=bits)
    return PublicKey(oid=key_oid, algorithm="Unknown", bits=None)


def _hex_colon(data: bytes) -> str:
    return ":".join("{:02X}".format(byte) for byte in data)


def _parse_basic_constraints(value: bytes) -> Tuple[bool, Optional[int], str]:
    node = parse_der_exact(value)
    if node.tag != TAG_SEQUENCE:
        raise DerError("basicConstraints is not a SEQUENCE")
    parts = children(node)
    is_ca = False
    path_length: Optional[int] = None
    index = 0
    if index < len(parts) and parts[index].tag == TAG_BOOLEAN:
        is_ca = decode_boolean(parts[index])
        index += 1
    if index < len(parts) and parts[index].tag == TAG_INTEGER:
        path_length = decode_integer(parts[index])
        index += 1
    if index != len(parts):
        raise DerError("basicConstraints has unexpected elements")
    if path_length is not None:
        summary = "CA={}, pathlen={}".format("true" if is_ca else "false", path_length)
    else:
        summary = "CA={}".format("true" if is_ca else "false")
    return is_ca, path_length, summary


def _parse_key_usage(value: bytes) -> Tuple[Tuple[str, ...], str]:
    node = parse_der_exact(value)
    bits, unused = decode_bit_string(node)
    flags = bit_string_bits(bits, unused)
    names = tuple(
        KEY_USAGE_NAMES[index] for index, set_bit in enumerate(flags) if set_bit and index < 9
    )
    return names, ", ".join(names) if names else "none"


def _parse_extended_key_usage(value: bytes) -> Tuple[Tuple[str, ...], str]:
    node = parse_der_exact(value)
    if node.tag != TAG_SEQUENCE:
        raise DerError("extKeyUsage is not a SEQUENCE")
    names: List[str] = []
    for item in children(node):
        if item.tag != TAG_OID:
            raise DerError("extKeyUsage entry is not an OID")
        oid = decode_oid(item)
        names.append(EXTENDED_KEY_USAGE_NAMES.get(oid, oid))
    return tuple(names), ", ".join(names) if names else "none"


def _parse_san(value: bytes) -> Tuple[Tuple[str, ...], Tuple[str, ...], str]:
    node = parse_der_exact(value)
    if node.tag != TAG_SEQUENCE:
        raise DerError("subjectAltName is not a SEQUENCE")
    dns: List[str] = []
    ips: List[str] = []
    parts: List[str] = []
    for item in children(node):
        if item.tag == 0x82:
            try:
                name = item.content.decode("ascii")
            except UnicodeDecodeError as exc:
                raise DerError("dNSName is not ASCII") from exc
            dns.append(name)
            parts.append("DNS:" + name)
        elif item.tag == 0x87:
            if len(item.content) not in (4, 16):
                raise DerError("iPAddress SAN must be 4 or 16 bytes")
            address = str(ipaddress.ip_address(item.content))
            ips.append(address)
            parts.append("IP:" + address)
    summary = ", ".join(parts) if parts else "present (no DNS or IP entries)"
    return tuple(dns), tuple(ips), summary


def _parse_ski(value: bytes) -> Tuple[str, str]:
    node = parse_der_exact(value)
    data = decode_octet_string(node)
    text = _hex_colon(data)
    return text, text


def _parse_aki(value: bytes) -> Tuple[Optional[str], str]:
    node = parse_der_exact(value)
    if node.tag != TAG_SEQUENCE:
        raise DerError("authorityKeyIdentifier is not a SEQUENCE")
    key_id: Optional[str] = None
    for item in children(node):
        if item.tag == 0x80:
            key_id = _hex_colon(item.content)
    return key_id, key_id if key_id is not None else "present"


def _parse_extensions(node: Node) -> Tuple[Tuple[Extension, ...], Dict[str, Any]]:
    wrapper = context_node(node, 3)
    if wrapper is None or wrapper.tag != TAG_SEQUENCE:
        raise DerError("extensions wrapper does not contain a SEQUENCE")
    extensions: List[Extension] = []
    values: Dict[str, Any] = {
        "is_ca": False,
        "path_length": None,
        "key_usage": None,
        "extended_key_usage": (),
        "san_dns": (),
        "san_ips": (),
        "has_san": False,
        "subject_key_id": None,
        "authority_key_id": None,
    }
    seen = set()
    for extension_node in children(wrapper):
        if extension_node.tag != TAG_SEQUENCE:
            raise DerError("Extension is not a SEQUENCE")
        parts = children(extension_node)
        if len(parts) not in (2, 3):
            raise DerError("Extension must have two or three elements")
        if parts[0].tag != TAG_OID:
            raise DerError("extension OID is not an OID")
        oid = decode_oid(parts[0])
        if oid in seen:
            raise DerError("duplicate extension {}".format(EXTENSION_NAMES.get(oid, oid)))
        seen.add(oid)
        critical = False
        if len(parts) == 3:
            critical = decode_boolean(parts[1])
        value = decode_octet_string(parts[-1])
        name = EXTENSION_NAMES.get(oid, "OID " + oid)
        if oid == OID_BASIC_CONSTRAINTS:
            is_ca, path_length, summary = _parse_basic_constraints(value)
            values["is_ca"] = is_ca
            values["path_length"] = path_length
        elif oid == OID_KEY_USAGE:
            key_usage, summary = _parse_key_usage(value)
            values["key_usage"] = key_usage
        elif oid == OID_EXT_KEY_USAGE:
            extended, summary = _parse_extended_key_usage(value)
            values["extended_key_usage"] = extended
        elif oid == OID_SUBJECT_ALT_NAME:
            dns, ips, summary = _parse_san(value)
            values["san_dns"] = dns
            values["san_ips"] = ips
            values["has_san"] = True
        elif oid == OID_SUBJECT_KEY_ID:
            key_id, summary = _parse_ski(value)
            values["subject_key_id"] = key_id
        elif oid == OID_AUTHORITY_KEY_ID:
            authority_id, summary = _parse_aki(value)
            values["authority_key_id"] = authority_id
        else:
            summary = "{} bytes".format(len(value))
        extensions.append(
            Extension(oid=oid, name=name, critical=critical, summary=summary, raw=value)
        )
    return tuple(extensions), values


def parse_certificate(der: bytes, index: int, line: int) -> Certificate:
    """Parse one DER certificate into a Certificate model."""
    outer = parse_der_exact(der)
    if outer.tag != TAG_SEQUENCE:
        raise DerError("certificate is not a SEQUENCE")
    outer_parts = children(outer)
    if len(outer_parts) != 3:
        raise DerError("certificate SEQUENCE must contain three elements")
    tbs_node, outer_alg_node, signature_node = outer_parts
    if tbs_node.tag != TAG_SEQUENCE:
        raise DerError("tbsCertificate is not a SEQUENCE")
    if signature_node.tag != TAG_BIT_STRING:
        raise DerError("signatureValue is not a BIT STRING")
    signature, unused = decode_bit_string(signature_node)
    if unused:
        raise DerError("signatureValue BIT STRING has unused bits")

    tbs_parts = children(tbs_node)
    position = 0
    version = 1
    if position < len(tbs_parts) and tbs_parts[position].tag == 0xA0:
        inner = context_node(tbs_parts[position], 0)
        if inner is None or inner.tag != TAG_INTEGER:
            raise DerError("version wrapper does not contain an INTEGER")
        raw_version = decode_integer(inner)
        if raw_version not in (0, 1, 2):
            raise DerError("unsupported certificate version {}".format(raw_version + 1))
        version = raw_version + 1
        position += 1
    if len(tbs_parts) < position + 6:
        raise DerError("tbsCertificate is missing required fields")

    serial = decode_integer(tbs_parts[position])
    tbs_alg = parse_algorithm_identifier(tbs_parts[position + 1])
    issuer = parse_name(tbs_parts[position + 2])
    validity_parts = children(tbs_parts[position + 3])
    if tbs_parts[position + 3].tag != TAG_SEQUENCE or len(validity_parts) != 2:
        raise DerError("validity must be a SEQUENCE of two times")
    not_before = decode_time(validity_parts[0])
    not_after = decode_time(validity_parts[1])
    subject = parse_name(tbs_parts[position + 4])
    public_key = parse_public_key(tbs_parts[position + 5])
    position += 6

    extensions: Tuple[Extension, ...] = ()
    ext_values: Dict[str, Any] = {
        "is_ca": False,
        "path_length": None,
        "key_usage": None,
        "extended_key_usage": (),
        "san_dns": (),
        "san_ips": (),
        "has_san": False,
        "subject_key_id": None,
        "authority_key_id": None,
    }
    saw_extensions = False
    for extra in tbs_parts[position:]:
        if extra.tag in (0x81, 0x82):
            continue
        if extra.tag == 0xA3:
            if saw_extensions:
                raise DerError("duplicate extensions wrapper")
            saw_extensions = True
            extensions, ext_values = _parse_extensions(extra)
            continue
        raise DerError("unexpected element 0x{:02x} in tbsCertificate".format(extra.tag))

    outer_alg = parse_algorithm_identifier(outer_alg_node)
    (
        signature_oid,
        signature_algorithm,
        signature_hash,
        pss_hash,
        pss_mgf,
        pss_salt,
        pss_trailer,
        signature_weak,
    ) = outer_alg
    (
        tbs_oid,
        tbs_algorithm,
        _tbs_hash,
        _tbs_pss_hash,
        _tbs_pss_mgf,
        _tbs_pss_salt,
        _tbs_pss_trailer,
        _tbs_weak,
    ) = tbs_alg

    return Certificate(
        index=index,
        line=line,
        fingerprint=hashlib.sha256(der).hexdigest(),
        version=version,
        serial=serial,
        serial_hex="{:X}".format(serial),
        tbs_der=tbs_node.raw,
        tbs_signature_oid=tbs_oid,
        tbs_signature_algorithm=tbs_algorithm,
        signature_oid=signature_oid,
        signature_algorithm=signature_algorithm,
        signature_hash=signature_hash,
        signature_weak=signature_weak,
        signature=signature,
        pss_hash=pss_hash,
        pss_mgf_hash=pss_mgf,
        pss_salt_length=pss_salt,
        pss_trailer_field=pss_trailer,
        issuer=issuer,
        subject=subject,
        not_before=not_before,
        not_after=not_after,
        public_key=public_key,
        is_ca=ext_values["is_ca"],
        path_length=ext_values["path_length"],
        key_usage=ext_values["key_usage"],
        extended_key_usage=ext_values["extended_key_usage"],
        san_dns=ext_values["san_dns"],
        san_ips=ext_values["san_ips"],
        has_san=ext_values["has_san"],
        subject_key_id=ext_values["subject_key_id"],
        authority_key_id=ext_values["authority_key_id"],
        extensions=extensions,
    )


def _decode_pem_body(body: str) -> bytes:
    if not body:
        raise ValueError("empty certificate block")
    if not BASE64_RE.match(body):
        raise ValueError("invalid base64 in certificate block")
    if len(body) % 4:
        raise ValueError("invalid base64 length in certificate block")
    try:
        return base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64 in certificate block") from exc


def parse_bundle_text(text: str, path: str) -> Bundle:
    """Scan PEM blocks in ``text`` and parse every CERTIFICATE block."""
    lines = text.splitlines()
    certificates: List[Certificate] = []
    problems: List[ParseProblem] = []
    seen_certificate = 0
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        begin = BEGIN_RE.match(stripped)
        if not begin:
            index += 1
            continue
        label = begin.group(1)
        start_line = index + 1
        index += 1
        body_lines: List[str] = []
        closed = False
        broken = False
        while index < len(lines):
            candidate = lines[index].strip()
            nested = BEGIN_RE.match(candidate)
            if nested:
                broken = True
                if label == CERTIFICATE_LABEL:
                    problems.append(
                        ParseProblem(
                            start_line,
                            "unterminated {} block before line {}".format(label, index + 1),
                        )
                    )
                closed = True
                break
            end = END_RE.match(candidate)
            if end:
                if end.group(1) != label:
                    broken = True
                    if label == CERTIFICATE_LABEL:
                        problems.append(
                            ParseProblem(
                                start_line,
                                "END {} does not match BEGIN {}".format(end.group(1), label),
                            )
                        )
                closed = True
                index += 1
                break
            body_lines.append(candidate)
            index += 1
        if not closed:
            if label == CERTIFICATE_LABEL:
                problems.append(ParseProblem(start_line, "unterminated {} block".format(label)))
        if label != CERTIFICATE_LABEL:
            continue
        seen_certificate += 1
        if broken or not closed:
            continue
        body = "".join(body_lines)
        try:
            der = _decode_pem_body(body)
        except ValueError as exc:
            problems.append(ParseProblem(start_line, str(exc)))
            continue
        try:
            certificate = parse_certificate(der, len(certificates), start_line)
        except DerError as exc:
            problems.append(ParseProblem(start_line, "invalid certificate: {}".format(exc)))
            continue
        certificates.append(certificate)
    if seen_certificate == 0:
        raise InputError("{}: no CERTIFICATE blocks found".format(path))
    return Bundle(path=path, certificates=certificates, problems=problems)


def parse_bundle(path: str) -> Bundle:
    """Read and parse a PEM bundle from disk."""
    return parse_bundle_text(read_bundle_file(path), path)


def load_valid_bundle(path: str) -> Bundle:
    """Parse a bundle and raise InputError on the first parse problem."""
    bundle = parse_bundle(path)
    problem = bundle.first_problem()
    if problem is not None:
        raise InputError("{}:{}: {}".format(path, problem.line, problem.message))
    return bundle


def attribute_label(oid: str) -> str:
    """Expose a stable label for an attribute OID (used by tooling)."""
    return ATTRIBUTE_NAMES.get(oid, oid)
