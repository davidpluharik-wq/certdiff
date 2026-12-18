"""Small DER and PEM builders for parser, analysis and render tests.

These constructors build structurally valid certificates with placeholder
signatures. They never contain real private keys; signature verification
tests use the synthetic certificates under ``examples/`` and ``tests/data/``.
"""

from __future__ import annotations

import base64
import ipaddress
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Sequence, Tuple

from certdiff.crypto import CURVES
from certdiff.oids import ATTRIBUTE_NAMES, EXTENDED_KEY_USAGE_NAMES

ATTR_BY_NAME = {name: oid for oid, name in ATTRIBUTE_NAMES.items()}

SIGNATURE_OIDS = {
    "rsa-md2": "1.2.840.113549.1.1.2",
    "rsa-md5": "1.2.840.113549.1.1.4",
    "rsa-sha1": "1.2.840.113549.1.1.5",
    "rsa-sha224": "1.2.840.113549.1.1.14",
    "rsa-sha256": "1.2.840.113549.1.1.11",
    "rsa-sha384": "1.2.840.113549.1.1.12",
    "rsa-sha512": "1.2.840.113549.1.1.13",
    "ecdsa-sha1": "1.2.840.10045.4.1",
    "ecdsa-sha256": "1.2.840.10045.4.3.2",
    "ecdsa-sha384": "1.2.840.10045.4.3.3",
    "ecdsa-sha512": "1.2.840.10045.4.3.4",
    "dsa-sha1": "1.2.840.10040.4.3",
    "ed25519": "1.3.101.112",
}

HASH_OIDS = {
    "md5": "1.2.840.113549.2.5",
    "sha1": "1.3.14.3.2.26",
    "sha256": "2.16.840.1.101.3.4.2.1",
    "sha384": "2.16.840.1.101.3.4.2.2",
    "sha512": "2.16.840.1.101.3.4.2.3",
}

CURVE_OIDS = {
    "P-256": "1.2.840.10045.3.1.7",
    "P-384": "1.3.132.0.34",
    "P-521": "1.3.132.0.35",
}

OID_BASIC_CONSTRAINTS = "2.5.29.19"
OID_KEY_USAGE = "2.5.29.15"
OID_EXT_KEY_USAGE = "2.5.29.37"
OID_SAN = "2.5.29.17"
OID_SKI = "2.5.29.14"
OID_AKI = "2.5.29.35"

KEY_USAGE_BITS = (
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


def utc(
    year: int, month: int, day: int, hour: int = 0, minute: int = 0, second: int = 0
) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def der(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        header = bytes([tag, length])
    else:
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([tag, 0x80 | len(encoded)]) + encoded
    return header + content


def seq(*items: bytes) -> bytes:
    return der(0x30, b"".join(items))


def set_of(*items: bytes) -> bytes:
    return der(0x31, b"".join(items))


def _base128(value: int) -> bytes:
    chunks = []
    while value:
        chunks.append(value & 0x7F)
        value >>= 7
    if not chunks:
        return b"\x00"
    chunks.reverse()
    return bytes(
        chunk | (0x80 if index < len(chunks) - 1 else 0) for index, chunk in enumerate(chunks)
    )


def oid(dotted: str) -> bytes:
    arcs = [int(part) for part in dotted.split(".")]
    body = bytearray(_base128(arcs[0] * 40 + arcs[1]))
    for arc in arcs[2:]:
        body.extend(_base128(arc))
    return der(0x06, bytes(body))


def integer(value: int) -> bytes:
    if value < 0:
        raise ValueError("negative integers are not used in these builders")
    if value == 0:
        return der(0x02, b"\x00")
    data = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if data[0] & 0x80:
        data = b"\x00" + data
    return der(0x02, data)


def boolean(value: bool) -> bytes:
    return der(0x01, b"\xff" if value else b"\x00")


def null() -> bytes:
    return der(0x05, b"")


def octet(data: bytes) -> bytes:
    return der(0x04, data)


def bit_string(data: bytes, unused: int = 0) -> bytes:
    return der(0x03, bytes([unused]) + data)


def utf8(value: str) -> bytes:
    return der(0x0C, value.encode("utf-8"))


def printable(value: str) -> bytes:
    return der(0x13, value.encode("ascii"))


def utc_time(value: datetime) -> bytes:
    return der(0x17, value.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def generalized_time(value: datetime) -> bytes:
    return der(0x18, value.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def time_node(value: datetime) -> bytes:
    if 1950 <= value.year <= 2049:
        return utc_time(value)
    return generalized_time(value)


def explicit(number: int, content: bytes) -> bytes:
    return der(0xA0 + number, content)


def primitive_context(number: int, content: bytes) -> bytes:
    return der(0x80 + number, content)


def name(attributes: Sequence[Tuple[str, str]], value_tag: str = "utf8") -> bytes:
    rdns = []
    for attribute, value in attributes:
        attr_oid = ATTR_BY_NAME.get(attribute, attribute)
        encode = utf8 if value_tag == "utf8" else printable
        rdns.append(set_of(seq(oid(attr_oid), encode(value))))
    return seq(*rdns)


def algorithm_identifier(kind: str) -> bytes:
    if kind == "pss":
        return pss_algorithm("sha256", "sha256", 32, 1)
    if kind == "pss-sha1":
        return pss_algorithm("sha1", "sha1", 20, 1)
    if kind == "pss-default":
        return seq(oid("1.2.840.113549.1.1.10"))
    if kind == "rsa-sha1":
        return seq(oid(SIGNATURE_OIDS[kind]), null())
    if kind.startswith("rsa-"):
        return seq(oid(SIGNATURE_OIDS[kind]), null())
    if kind in ("ed25519", "dsa-sha1"):
        return seq(oid(SIGNATURE_OIDS[kind]))
    if kind.startswith("ecdsa-"):
        return seq(oid(SIGNATURE_OIDS[kind]))
    raise ValueError("unknown signature kind {}".format(kind))


def hash_algorithm_identifier(hash_name: str) -> bytes:
    return seq(oid(HASH_OIDS[hash_name]), null())


def pss_algorithm(hash_name: str, mgf_hash: str, salt: int, trailer: int) -> bytes:
    mgf = seq(oid("1.2.840.113549.1.1.8"), hash_algorithm_identifier(mgf_hash))
    params = seq(
        explicit(0, hash_algorithm_identifier(hash_name)),
        explicit(1, mgf),
        explicit(2, integer(salt)),
        explicit(3, integer(trailer)),
    )
    return seq(oid("1.2.840.113549.1.1.10"), params)


def spki_rsa(bits: int = 2048) -> bytes:
    if bits == 1024:
        modulus = (1 << 1023) + 0x12345
    else:
        modulus = (1 << (bits - 1)) + 0x12345
    rsa_key = seq(integer(modulus), integer(65537))
    alg = seq(oid("1.2.840.113549.1.1.1"), null())
    return seq(alg, bit_string(rsa_key))


def spki_ec(curve: str = "P-256") -> bytes:
    curve_oid = CURVE_OIDS.get(curve, "1.2.3.4.5")
    alg = seq(oid("1.2.840.10045.2.1"), oid(curve_oid))
    if curve in CURVES:
        params = CURVES[curve]
        size = params[6]
        point = b"\x04" + params[3].to_bytes(size, "big") + params[4].to_bytes(size, "big")
    else:
        point = b"\x04\x01\x02"
    return seq(alg, bit_string(point))


def spki_ed25519() -> bytes:
    alg = seq(oid("1.3.101.112"))
    return seq(alg, bit_string(b"\x00" * 32))


def spki_dsa() -> bytes:
    params = seq(integer((1 << 1023) + 7), integer((1 << 159) + 7), integer(2))
    alg = seq(oid("1.2.840.10040.4.1"), params)
    return seq(alg, bit_string(integer(123456789)))


def spki_unknown() -> bytes:
    alg = seq(oid("1.2.3.4.5.6"))
    return seq(alg, bit_string(b"\x01\x02\x03"))


def extension(extension_oid: str, critical: bool, value: bytes) -> bytes:
    parts = [oid(extension_oid)]
    if critical:
        parts.append(boolean(True))
    parts.append(octet(value))
    return seq(*parts)


def ext_basic_constraints(
    is_ca: Optional[bool] = False, path_length: Optional[int] = None, critical: bool = True
) -> bytes:
    parts = []
    if is_ca is not None:
        parts.append(boolean(is_ca))
    if path_length is not None:
        parts.append(integer(path_length))
    return extension(OID_BASIC_CONSTRAINTS, critical, seq(*parts))


def ext_key_usage(names: Sequence[str], critical: bool = True) -> bytes:
    bits = [False] * 9
    for item in names:
        bits[KEY_USAGE_BITS.index(item)] = True
    set_indices = [index for index, set_bit in enumerate(bits) if set_bit]
    total_bits = (max(set_indices) + 1) if set_indices else 0
    byte_count = (total_bits + 7) // 8
    data = bytearray(byte_count)
    for index in range(total_bits):
        if bits[index]:
            data[index // 8] |= 0x80 >> (index % 8)
    unused = byte_count * 8 - total_bits
    return extension(OID_KEY_USAGE, critical, bit_string(bytes(data), unused))


def ext_extended_key_usage(names: Sequence[str], critical: bool = False) -> bytes:
    reverse = {name: oid_value for oid_value, name in EXTENDED_KEY_USAGE_NAMES.items()}
    items = []
    for item in names:
        items.append(oid(reverse.get(item, item)))
    return extension(OID_EXT_KEY_USAGE, critical, seq(*items))


def ext_san(dns: Sequence[str] = (), ips: Sequence[str] = (), critical: bool = False) -> bytes:
    items: List[bytes] = []
    for hostname in dns:
        items.append(primitive_context(2, hostname.encode("ascii")))
    for address in ips:
        items.append(primitive_context(7, ipaddress.ip_address(address).packed))
    return extension(OID_SAN, critical, seq(*items))


def ext_ski(data: bytes = b"\x01\x02\x03") -> bytes:
    return extension(OID_SKI, False, octet(data))


def ext_aki(data: bytes = b"\x04\x05\x06") -> bytes:
    return extension(OID_AKI, False, seq(primitive_context(0, data)))


def ext_unknown(critical: bool = False) -> bytes:
    return extension("1.2.3.4.5.6", critical, seq(integer(1)))


def make_cert_der(
    subject: Sequence[Tuple[str, str]] = (("CN", "leaf.example.test"),),
    issuer: Sequence[Tuple[str, str]] = (("CN", "Test Root CA"),),
    serial: int = 1,
    not_before: Optional[datetime] = None,
    not_after: Optional[datetime] = None,
    is_ca: Optional[bool] = False,
    path_length: Optional[int] = None,
    key_usage: Optional[Sequence[str]] = ("digitalSignature",),
    extended_key_usage: Optional[Sequence[str]] = ("serverAuth",),
    san_dns: Sequence[str] = ("leaf.example.test",),
    san_ips: Sequence[str] = (),
    include_san: bool = False,
    sig_alg: str = "rsa-sha256",
    tbs_sig_alg: Optional[str] = None,
    key_alg: str = "rsa",
    curve: str = "P-256",
    rsa_bits: int = 2048,
    signature: bytes = b"\x01\x02\x03\x04",
    version: int = 3,
    include_basic_constraints: bool = True,
    include_ski: bool = True,
    include_aki: bool = True,
    extra_extensions: Sequence[bytes] = (),
    unique_ids: bool = False,
    subject_value_tag: str = "utf8",
    serial_override: Optional[int] = None,
) -> bytes:
    before = not_before or utc(2026, 1, 1)
    after = not_after or utc(2027, 12, 31)
    if key_alg == "rsa":
        spki = spki_rsa(rsa_bits)
    elif key_alg == "ec":
        spki = spki_ec(curve)
    elif key_alg == "ed25519":
        spki = spki_ed25519()
    elif key_alg == "dsa":
        spki = spki_dsa()
    else:
        spki = spki_unknown()
    extensions: List[bytes] = []
    if include_basic_constraints:
        extensions.append(ext_basic_constraints(is_ca, path_length))
    if key_usage is not None:
        extensions.append(ext_key_usage(key_usage))
    if extended_key_usage is not None:
        extensions.append(ext_extended_key_usage(extended_key_usage))
    if san_dns or san_ips or include_san:
        extensions.append(ext_san(san_dns, san_ips))
    if include_ski:
        extensions.append(ext_ski())
    if include_aki:
        extensions.append(ext_aki())
    extensions.extend(extra_extensions)
    version_node = explicit(0, integer(version - 1)) if version != 1 else b""
    tbs_parts = [
        version_node,
        integer(serial if serial_override is None else serial_override),
        algorithm_identifier(tbs_sig_alg or sig_alg),
        name(issuer),
        seq(time_node(before), time_node(after)),
        name(subject, value_tag=subject_value_tag),
        spki,
    ]
    if unique_ids:
        tbs_parts.append(primitive_context(1, b"\x00\xaa"))
        tbs_parts.append(primitive_context(2, b"\x00\xbb"))
    if extensions:
        tbs_parts.append(explicit(3, seq(*extensions)))
    tbs = seq(*tbs_parts)
    return seq(tbs, algorithm_identifier(sig_alg), bit_string(signature))


def pem_for_der(data: bytes, label: str = "CERTIFICATE") -> str:
    encoded = base64.b64encode(data).decode("ascii")
    lines = [encoded[index : index + 64] for index in range(0, len(encoded), 64)]
    return "-----BEGIN {}-----\n{}\n-----END {}-----\n".format(label, "\n".join(lines), label)


def pem_bundle(*ders: bytes) -> str:
    return "".join(pem_for_der(item) for item in ders)


def tamper_last_byte(pem_text: str, block_index: int = 0) -> str:
    """Flip the final byte of the selected certificate's DER signature."""
    marker_begin = "-----BEGIN CERTIFICATE-----"
    marker_end = "-----END CERTIFICATE-----"
    blocks = []
    rest = pem_text
    while marker_begin in rest:
        before, after = rest.split(marker_begin, 1)
        body, tail = after.split(marker_end, 1)
        data = bytearray(base64.b64decode("".join(body.split())))
        blocks.append((before, data))
        rest = tail
    before, data = blocks[block_index]
    blocks[block_index] = (before, data)
    if block_index != 0:
        raise ValueError("only the first block can be tampered with conveniently")
    target_before, target_data = blocks[0]
    target_data[-1] ^= 0x01
    rebuilt = target_before + pem_for_der(bytes(target_data))
    # Append any remaining certificate blocks unchanged.
    remaining = pem_text.split(marker_end, 1)[1]
    return rebuilt + remaining


def cert_count(pem_text: str) -> int:
    return pem_text.count("-----BEGIN CERTIFICATE-----")


def iter_lines(text: str) -> Iterable[str]:
    return iter(text.splitlines())
