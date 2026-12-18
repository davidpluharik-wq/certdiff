"""Data structures for parsed certificates, chains, findings and diffs."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from certdiff.oids import ATTRIBUTE_NAMES, OID_COMMON_NAME


@dataclass(frozen=True)
class Name:
    """A distinguished name: an ordered tuple of RDNs, each a set of attributes."""

    rdns: Tuple[Tuple[Tuple[str, str], ...], ...]

    def attributes(self) -> List[Tuple[str, str]]:
        result: List[Tuple[str, str]] = []
        for rdn in self.rdns:
            result.extend(rdn)
        return result

    def common_names(self) -> List[str]:
        return [value for oid, value in self.attributes() if oid == OID_COMMON_NAME]

    def display(self) -> str:
        attributes = self.attributes()
        common = [item for item in attributes if item[0] == OID_COMMON_NAME]
        rest = [item for item in attributes if item[0] != OID_COMMON_NAME]
        parts = []
        for oid, value in common + rest:
            label = ATTRIBUTE_NAMES.get(oid, oid)
            parts.append("{}={}".format(label, value))
        return ", ".join(parts) if parts else "(empty name)"

    def canonical(self) -> Tuple[Tuple[Tuple[str, str], ...], ...]:
        """Normalized form for issuer/subject matching."""
        normalized = []
        for rdn in self.rdns:
            attrs = tuple(sorted((oid, " ".join(value.split()).casefold()) for oid, value in rdn))
            normalized.append(attrs)
        return tuple(normalized)


@dataclass(frozen=True)
class Extension:
    oid: str
    name: str
    critical: bool
    summary: str
    raw: bytes = field(repr=False, default=b"")


@dataclass(frozen=True)
class PublicKey:
    oid: str
    algorithm: str
    bits: Optional[int]
    curve: Optional[str] = None
    curve_oid: Optional[str] = None
    rsa_modulus: int = field(default=0, repr=False)
    rsa_exponent: int = field(default=0, repr=False)
    ec_x: int = field(default=0, repr=False)
    ec_y: int = field(default=0, repr=False)

    def summary(self) -> str:
        if self.algorithm == "RSA":
            return "RSA {} bits".format(self.bits)
        if self.algorithm == "EC":
            if self.curve:
                return "EC {} ({} bits)".format(self.curve, self.bits)
            return "EC (unsupported curve {})".format(self.curve_oid or "unknown")
        if self.bits:
            return "{} ({} bits)".format(self.algorithm, self.bits)
        return self.algorithm


@dataclass(frozen=True)
class Certificate:
    index: int
    line: int
    fingerprint: str
    version: int
    serial: int
    serial_hex: str
    tbs_der: bytes = field(repr=False)
    tbs_signature_oid: str
    tbs_signature_algorithm: str
    signature_oid: str
    signature_algorithm: str
    signature_hash: Optional[str]
    signature_weak: bool
    signature: bytes = field(repr=False)
    pss_hash: Optional[str] = None
    pss_mgf_hash: Optional[str] = None
    pss_salt_length: Optional[int] = None
    pss_trailer_field: Optional[int] = None
    issuer: Name = field(default_factory=lambda: Name(()))
    subject: Name = field(default_factory=lambda: Name(()))
    not_before: datetime = field(default_factory=lambda: datetime.min)
    not_after: datetime = field(default_factory=lambda: datetime.min)
    public_key: PublicKey = field(
        default_factory=lambda: PublicKey(oid="", algorithm="Unknown", bits=None)
    )
    is_ca: bool = False
    path_length: Optional[int] = None
    key_usage: Optional[Tuple[str, ...]] = None
    extended_key_usage: Tuple[str, ...] = ()
    san_dns: Tuple[str, ...] = ()
    san_ips: Tuple[str, ...] = ()
    has_san: bool = False
    subject_key_id: Optional[str] = None
    authority_key_id: Optional[str] = None
    extensions: Tuple[Extension, ...] = ()

    def self_issued(self) -> bool:
        return self.subject.canonical() == self.issuer.canonical()

    def role(self) -> str:
        if not self.is_ca:
            return "leaf"
        if self.self_issued():
            return "root"
        return "intermediate"

    def label(self) -> str:
        return self.subject.display()


@dataclass(frozen=True)
class ParseProblem:
    line: int
    message: str


@dataclass
class Bundle:
    path: str
    certificates: List[Certificate] = field(default_factory=list)
    problems: List[ParseProblem] = field(default_factory=list)

    def has_errors(self) -> bool:
        return bool(self.problems)

    def first_problem(self) -> Optional[ParseProblem]:
        return self.problems[0] if self.problems else None


@dataclass(frozen=True)
class VerifyResult:
    status: str
    detail: str


@dataclass(frozen=True)
class Finding:
    line: int
    severity: str
    code: str
    message: str


@dataclass(frozen=True)
class ChainLink:
    child: int
    issuer: Optional[int]
    status: str
    detail: str


@dataclass(frozen=True)
class Chain:
    leaf: int
    certificates: Tuple[int, ...]
    links: Tuple[ChainLink, ...]
    complete: bool
    ordered: bool


@dataclass
class Analysis:
    bundle: Bundle
    at: datetime
    hostname: Optional[str]
    chains: Tuple[Chain, ...]
    findings: Tuple[Finding, ...]

    def summary(self) -> Tuple[int, int, int]:
        errors = sum(1 for finding in self.findings if finding.severity == "error")
        warnings = sum(1 for finding in self.findings if finding.severity == "warning")
        return errors, warnings, len(self.findings)


@dataclass(frozen=True)
class DiffField:
    field: str
    old: str
    new: str


@dataclass(frozen=True)
class DiffChange:
    kind: str
    subject: str
    serial: str
    old_index: Optional[int]
    new_index: Optional[int]
    fields: Tuple[DiffField, ...] = ()


@dataclass
class DiffResult:
    old_path: str
    new_path: str
    old_count: int
    new_count: int
    changes: Tuple[DiffChange, ...]


@dataclass(frozen=True)
class Stats:
    bundle: str
    certificates: int
    leaves: int
    intermediates: int
    roots: int
    expired: int
    expiring_soon: int
    not_yet_valid: int
    invalid_validity: int
    valid: int
    chains: int
    signature_algorithms: Dict[str, int]
    key_algorithms: Dict[str, int]
    errors: int
    warnings: int
    findings: int
    earliest_expiry: Optional[datetime]


@dataclass(frozen=True)
class InventoryEntry:
    certificate: Certificate
    role: str
    status: str
