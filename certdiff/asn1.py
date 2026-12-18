"""Strict DER decoding helpers used by the X.509 parser."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Tuple

TAG_BOOLEAN = 0x01
TAG_INTEGER = 0x02
TAG_BIT_STRING = 0x03
TAG_OCTET_STRING = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_UTF8_STRING = 0x0C
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_PRINTABLE_STRING = 0x13
TAG_TELETEX_STRING = 0x14
TAG_IA5_STRING = 0x16
TAG_UTC_TIME = 0x17
TAG_GENERALIZED_TIME = 0x18
TAG_UNIVERSAL_STRING = 0x1C
TAG_BMP_STRING = 0x1E

STRING_TAGS = {
    TAG_UTF8_STRING,
    TAG_PRINTABLE_STRING,
    TAG_TELETEX_STRING,
    TAG_IA5_STRING,
    TAG_UNIVERSAL_STRING,
    TAG_BMP_STRING,
}

_UTC_RE = re.compile(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$")
_GENERALIZED_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$")


class DerError(ValueError):
    """A byte string is not valid DER for the requested type."""


@dataclass(frozen=True)
class Node:
    """One decoded DER TLV value."""

    tag: int
    content: bytes
    raw: bytes
    offset: int


def parse_der(data: bytes, offset: int = 0) -> Tuple[Node, int]:
    """Decode one DER value at ``offset`` and return it with the next offset."""
    start = offset
    if offset >= len(data):
        raise DerError("unexpected end of DER data")
    tag = data[offset]
    offset += 1
    if tag & 0x1F == 0x1F:
        raise DerError("high-tag-number DER values are not supported")
    if offset >= len(data):
        raise DerError("unexpected end of DER length")
    first = data[offset]
    offset += 1
    if first < 0x80:
        length = first
    elif first == 0x80:
        raise DerError("indefinite length is not valid DER")
    else:
        count = first & 0x7F
        if count > 4:
            raise DerError("DER length field is too large")
        if offset + count > len(data):
            raise DerError("truncated DER length")
        length_bytes = data[offset : offset + count]
        offset += count
        if length_bytes[0] == 0:
            raise DerError("non-minimal DER length")
        length = int.from_bytes(length_bytes, "big")
        if length < 0x80:
            raise DerError("non-minimal DER length")
    end = offset + length
    if end > len(data):
        raise DerError("DER value extends past the end of the input")
    return Node(tag=tag, content=data[offset:end], raw=data[start:end], offset=start), end


def parse_der_exact(data: bytes) -> Node:
    """Decode exactly one DER value and reject trailing bytes."""
    node, end = parse_der(data, 0)
    if end != len(data):
        raise DerError("trailing data after DER value")
    return node


def children(node: Node) -> List[Node]:
    """Decode the concatenated child values inside a constructed node."""
    result: List[Node] = []
    offset = 0
    while offset < len(node.content):
        child, offset = parse_der(node.content, offset)
        result.append(child)
    return result


def expect_tag(node: Node, tag: int, what: str) -> Node:
    if node.tag != tag:
        raise DerError("expected {} (tag 0x{:02x})".format(what, tag))
    return node


def decode_boolean(node: Node) -> bool:
    expect_tag(node, TAG_BOOLEAN, "BOOLEAN")
    if len(node.content) != 1 or node.content[0] not in (0x00, 0xFF):
        raise DerError("invalid DER BOOLEAN")
    return node.content[0] == 0xFF


def decode_integer(node: Node) -> int:
    expect_tag(node, TAG_INTEGER, "INTEGER")
    content = node.content
    if not content:
        raise DerError("empty INTEGER")
    if content[0] & 0x80:
        raise DerError("negative INTEGER is not supported")
    if len(content) > 1 and content[0] == 0x00 and not content[1] & 0x80:
        raise DerError("non-minimal INTEGER")
    return int.from_bytes(content, "big")


def decode_oid(node: Node) -> str:
    expect_tag(node, TAG_OID, "OBJECT IDENTIFIER")
    content = node.content
    if not content:
        raise DerError("empty OBJECT IDENTIFIER")
    if content[-1] & 0x80:
        raise DerError("truncated OBJECT IDENTIFIER")
    arcs: List[int] = []
    value = 0
    at_start = True
    for byte in content:
        if at_start and byte == 0x80:
            raise DerError("non-minimal OBJECT IDENTIFIER arc")
        at_start = False
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            arcs.append(value)
            value = 0
            at_start = True
    first = arcs[0]
    if first < 40:
        head = [0, first]
    elif first < 80:
        head = [1, first - 40]
    else:
        head = [2, first - 80]
    return ".".join(str(part) for part in head + arcs[1:])


def decode_bit_string(node: Node) -> Tuple[bytes, int]:
    expect_tag(node, TAG_BIT_STRING, "BIT STRING")
    content = node.content
    if not content:
        raise DerError("empty BIT STRING")
    unused = content[0]
    if unused > 7:
        raise DerError("invalid BIT STRING unused-bit count")
    bits = content[1:]
    if not bits and unused:
        raise DerError("empty BIT STRING has unused bits")
    if unused and bits and bits[-1] & ((1 << unused) - 1):
        raise DerError("BIT STRING has non-zero padding bits")
    return bits, unused


def decode_octet_string(node: Node) -> bytes:
    expect_tag(node, TAG_OCTET_STRING, "OCTET STRING")
    return node.content


def decode_null(node: Node) -> None:
    expect_tag(node, TAG_NULL, "NULL")
    if node.content:
        raise DerError("NULL must be empty")


def decode_string(node: Node) -> str:
    if node.tag not in STRING_TAGS:
        raise DerError("unsupported string tag 0x{:02x}".format(node.tag))
    try:
        if node.tag == TAG_BMP_STRING:
            return node.content.decode("utf-16-be")
        if node.tag == TAG_UNIVERSAL_STRING:
            return node.content.decode("utf-32-be")
        if node.tag == TAG_TELETEX_STRING:
            return node.content.decode("latin-1")
        return node.content.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DerError("invalid string bytes: {}".format(exc)) from exc


def decode_time(node: Node) -> datetime:
    """Decode UTCTime or GeneralizedTime into a timezone-aware UTC datetime."""
    try:
        text = node.content.decode("ascii")
    except UnicodeDecodeError as exc:
        raise DerError("time value is not ASCII") from exc
    if node.tag == TAG_UTC_TIME:
        match = _UTC_RE.match(text)
        if not match:
            raise DerError("invalid UTCTime value")
        year = int(match.group(1))
        year += 2000 if year < 50 else 1900
        parts = [int(part) for part in match.groups()[1:]]
        try:
            return datetime(year, *parts, tzinfo=timezone.utc)
        except ValueError as exc:
            raise DerError("invalid UTCTime value: {}".format(exc)) from exc
    if node.tag == TAG_GENERALIZED_TIME:
        match = _GENERALIZED_RE.match(text)
        if not match:
            raise DerError("invalid GeneralizedTime value")
        parts = [int(part) for part in match.groups()]
        try:
            return datetime(*parts, tzinfo=timezone.utc)
        except ValueError as exc:
            raise DerError("invalid GeneralizedTime value: {}".format(exc)) from exc
    raise DerError("expected UTCTime or GeneralizedTime")


def context_node(node: Node, number: int) -> Optional[Node]:
    """Return the tagged content of an EXPLICIT [number] wrapper, if present."""
    expected = 0xA0 + number
    if node.tag != expected:
        return None
    inner = children(node)
    if len(inner) != 1:
        raise DerError("context-specific wrapper must contain one value")
    return inner[0]


def bit_string_bits(data: bytes, unused: int) -> List[bool]:
    """Expand a BIT STRING payload into individual bits, most significant first."""
    total_bits = len(data) * 8 - unused
    bits: List[bool] = []
    for index in range(total_bits):
        byte = data[index // 8]
        bits.append(bool(byte & (0x80 >> (index % 8))))
    return bits


def require(condition: bool, message: str) -> None:
    """Raise a DerError when a structural condition does not hold."""
    if not condition:
        raise DerError(message)
