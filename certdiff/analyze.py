"""Chain building, policy findings, hostname matching, statistics and diffing."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from certdiff.crypto import verify_certificate
from certdiff.errors import InputError
from certdiff.model import (
    Analysis,
    Bundle,
    Certificate,
    Chain,
    ChainLink,
    DiffChange,
    DiffField,
    DiffResult,
    Finding,
    InventoryEntry,
    Stats,
)
from certdiff.oids import BROKEN_HASHES, HASH_NAMES

EXPIRY_WARNING_DAYS = 30
EXPIRY_WARNING_SECONDS = EXPIRY_WARNING_DAYS * 86400
_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def format_time(value: datetime) -> str:
    """Format a datetime as UTC ISO 8601 with a trailing Z."""
    utc = value.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_timestamp(value: str) -> datetime:
    """Parse YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ as UTC."""
    text = value.strip()
    try:
        if _DATE_RE.match(text):
            parsed = datetime.strptime(text, "%Y-%m-%d")
        elif _TIMESTAMP_RE.match(text):
            parsed = datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
        else:
            raise ValueError("unsupported format")
    except ValueError as exc:
        raise InputError(
            "invalid --at timestamp {!r}: use YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ".format(value)
        ) from exc
    return parsed.replace(tzinfo=timezone.utc)


def now_utc() -> datetime:
    """Return the current UTC time truncated to whole seconds."""
    return datetime.now(timezone.utc).replace(microsecond=0)


def _days_phrase(seconds: float) -> str:
    days = int(seconds // 86400)
    if days <= 0:
        return "less than a day"
    if days == 1:
        return "1 day"
    return "{} days".format(days)


def expiry_status(cert: Certificate, at: datetime) -> Tuple[str, Optional[Finding]]:
    """Return the certificate's status at ``at`` and an optional finding."""
    line = cert.line
    if cert.not_before >= cert.not_after:
        return "invalid-validity", Finding(
            line=line,
            severity="error",
            code="invalid-validity",
            message=(
                "certificate validity window is empty or reversed "
                "(notBefore {}, notAfter {})".format(
                    format_time(cert.not_before), format_time(cert.not_after)
                )
            ),
        )
    if at < cert.not_before:
        delta = (cert.not_before - at).total_seconds()
        return "not-yet-valid", Finding(
            line=line,
            severity="error",
            code="not-yet-valid",
            message="certificate is not valid until {} ({} after the reference time)".format(
                format_time(cert.not_before), _days_phrase(delta)
            ),
        )
    if at > cert.not_after:
        delta = (at - cert.not_after).total_seconds()
        return "expired", Finding(
            line=line,
            severity="error",
            code="expired",
            message="certificate expired on {} ({} ago)".format(
                format_time(cert.not_after), _days_phrase(delta)
            ),
        )
    delta = (cert.not_after - at).total_seconds()
    if delta <= EXPIRY_WARNING_SECONDS:
        return "expiring-soon", Finding(
            line=line,
            severity="warning",
            code="expiring-soon",
            message="certificate expires on {} ({} left)".format(
                format_time(cert.not_after), _days_phrase(delta)
            ),
        )
    return "valid", None


def _weak_signature_finding(cert: Certificate) -> Optional[Finding]:
    if not cert.signature_weak:
        return None
    digest = cert.signature_hash or "unknown"
    severity = "error" if digest in BROKEN_HASHES else "warning"
    hash_name = HASH_NAMES.get(digest, digest.upper())
    return Finding(
        line=cert.line,
        severity=severity,
        code="weak-signature",
        message=(
            "certificate is signed with weak algorithm {} ({}); use SHA-256 or stronger".format(
                cert.signature_algorithm, hash_name
            )
        ),
    )


def _weak_key_finding(cert: Certificate) -> Optional[Finding]:
    key = cert.public_key
    if key.algorithm == "RSA" and key.bits is not None and key.bits < 2048:
        return Finding(
            line=cert.line,
            severity="warning",
            code="weak-key",
            message="RSA public key is {} bits; use at least 2048 bits".format(key.bits),
        )
    return None


def _algorithm_mismatch_finding(cert: Certificate) -> Optional[Finding]:
    if (
        cert.tbs_signature_oid != cert.signature_oid
        or cert.tbs_signature_algorithm != cert.signature_algorithm
    ):
        return Finding(
            line=cert.line,
            severity="error",
            code="algorithm-mismatch",
            message=(
                "tbsCertificate signature algorithm {} differs from outer signature algorithm "
                "{}".format(cert.tbs_signature_algorithm, cert.signature_algorithm)
            ),
        )
    return None


def _link_verify_results(
    certs: List[Certificate], start: int
) -> Tuple[Chain, List[Tuple[ChainLink, object]]]:
    """Build one chain from ``start``; return the chain and per-link verify results."""
    chain = [start]
    links: List[ChainLink] = []
    results: List[Tuple[ChainLink, object]] = []
    visited = {start}
    current = start
    complete = False
    while True:
        cert = certs[current]
        if cert.self_issued():
            result = verify_certificate(cert, cert)
            link = ChainLink(
                child=current, issuer=current, status=result.status, detail=result.detail
            )
            links.append(link)
            results.append((link, result))
            complete = True
            break
        matching = [
            candidate.index
            for candidate in certs
            if candidate.index != current
            and candidate.subject.canonical() == cert.issuer.canonical()
        ]
        if not matching:
            link = ChainLink(
                child=current,
                issuer=None,
                status="missing",
                detail="issuer {} is not in the bundle".format(cert.issuer.display()),
            )
            links.append(link)
            break
        fresh = [index for index in matching if index not in visited]
        if not fresh:
            loop_target = matching[0]
            link = ChainLink(
                child=current,
                issuer=loop_target,
                status="loop",
                detail="issuer chain returns to certificate {}".format(loop_target),
            )
            links.append(link)
            break
        chosen = fresh[0]
        result = verify_certificate(cert, certs[chosen])
        if result.status != "ok":
            for candidate in fresh[1:]:
                alternative = verify_certificate(cert, certs[candidate])
                if alternative.status == "ok":
                    chosen = candidate
                    result = alternative
                    break
        link = ChainLink(child=current, issuer=chosen, status=result.status, detail=result.detail)
        links.append(link)
        results.append((link, result))
        visited.add(chosen)
        chain.append(chosen)
        current = chosen
    order = {cert.index: position for position, cert in enumerate(certs)}
    ordered = True
    for link in links:
        if link.issuer is not None and link.issuer != link.child:
            if order[link.issuer] < order[link.child]:
                ordered = False
    return (
        Chain(
            leaf=start,
            certificates=tuple(chain),
            links=tuple(links),
            complete=complete,
            ordered=ordered,
        ),
        results,
    )


def build_chains(certs: List[Certificate]) -> Tuple[Chain, ...]:
    """Build certificate chains starting from every end-entity certificate."""
    if not certs:
        return ()
    leaves = [cert.index for cert in certs if not cert.is_ca]
    if leaves:
        starts = leaves
    else:
        roots = [cert.index for cert in certs if cert.is_ca and cert.self_issued()]
        if roots:
            starts = roots
        else:
            subject_names = {cert.subject.canonical() for cert in certs}
            starts = [
                cert.index
                for cert in certs
                if cert.is_ca
                and sum(
                    1 for other in certs if other.issuer.canonical() == cert.subject.canonical()
                )
                == 0
                and cert.subject.canonical() not in {other.issuer.canonical() for other in certs}
            ]
            if not starts:
                starts = [cert.index for cert in certs]
            _ = subject_names
    chains = []
    for start in starts:
        chain, _results = _link_verify_results(certs, start)
        chains.append(chain)
    return tuple(chains)


def normalize_hostname(value: str) -> str:
    """Lowercase a hostname and drop one trailing dot."""
    host = value.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    return host


def _dns_matches(pattern: str, host: str) -> bool:
    wanted = pattern.strip().lower()
    if wanted.endswith("."):
        wanted = wanted[:-1]
    if not wanted or not host:
        return False
    if "*" in wanted:
        if not wanted.startswith("*.") or "*" in wanted[2:]:
            return False
        suffix = wanted[2:]
        if not suffix or not host.endswith("." + suffix):
            return False
        prefix = host[: -(len(suffix) + 1)]
        return bool(prefix) and "." not in prefix
    return wanted == host


def matches_hostname(cert: Certificate, hostname: str) -> bool:
    """Whether an end-entity certificate covers ``hostname``."""
    host = normalize_hostname(hostname)
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        target = str(address)
        return any(str(ipaddress.ip_address(value)) == target for value in cert.san_ips)
    patterns = cert.san_dns if cert.has_san else tuple(cert.subject.common_names())
    return any(_dns_matches(pattern, host) for pattern in patterns)


def _san_text(cert: Certificate) -> str:
    parts = ["DNS:" + name for name in cert.san_dns] + ["IP:" + ip for ip in cert.san_ips]
    return ", ".join(parts) if parts else "(none)"


def _add_finding(findings: List[Finding], finding: Finding) -> None:
    findings.append(finding)


def analyze_bundle(bundle: Bundle, at: datetime, hostname: Optional[str] = None) -> Analysis:
    """Audit a parsed bundle at ``at`` for expiry, chain and hostname problems."""
    if hostname is not None:
        hostname = hostname.strip()
        if not hostname:
            raise InputError("hostname must not be empty")
    findings: List[Finding] = []
    for problem in bundle.problems:
        _add_finding(findings, Finding(problem.line, "error", "parse-error", problem.message))
    certs = bundle.certificates

    seen_fingerprints: Dict[str, int] = {}
    for cert in certs:
        _status, expiry_finding = expiry_status(cert, at)
        if expiry_finding is not None:
            _add_finding(findings, expiry_finding)
        weak_sig = _weak_signature_finding(cert)
        if weak_sig is not None:
            _add_finding(findings, weak_sig)
        weak_key = _weak_key_finding(cert)
        if weak_key is not None:
            _add_finding(findings, weak_key)
        mismatch = _algorithm_mismatch_finding(cert)
        if mismatch is not None:
            _add_finding(findings, mismatch)
        if cert.fingerprint in seen_fingerprints:
            _add_finding(
                findings,
                Finding(
                    line=cert.line,
                    severity="warning",
                    code="duplicate-certificate",
                    message="certificate duplicates certificate {} (SHA-256 {})".format(
                        seen_fingerprints[cert.fingerprint], cert.fingerprint[:16]
                    ),
                ),
            )
        else:
            seen_fingerprints[cert.fingerprint] = cert.index

    chains = build_chains(certs)
    for chain in chains:
        for link in chain.links:
            child = certs[link.child]
            if link.issuer is None:
                _add_finding(
                    findings,
                    Finding(
                        line=child.line,
                        severity="error",
                        code="missing-issuer",
                        message="certificate {} ({}) has issuer {} which is not in the bundle".format(
                            child.index, child.label(), child.issuer.display()
                        ),
                    ),
                )
            elif link.status == "loop":
                issuer = certs[link.issuer]
                _add_finding(
                    findings,
                    Finding(
                        line=child.line,
                        severity="error",
                        code="chain-loop",
                        message=(
                            "certificate {} ({}) issuer chain loops back to certificate {} ({})"
                        ).format(child.index, child.label(), issuer.index, issuer.label()),
                    ),
                )
            if link.issuer is not None and link.issuer != link.child:
                issuer = certs[link.issuer]
                if link.issuer < link.child:
                    _add_finding(
                        findings,
                        Finding(
                            line=child.line,
                            severity="error",
                            code="chain-order",
                            message=(
                                "issuer certificate {} ({}) appears before certificate {} ({}); "
                                "order bundles leaf first, root last"
                            ).format(issuer.index, issuer.label(), child.index, child.label()),
                        ),
                    )
                if not issuer.is_ca:
                    _add_finding(
                        findings,
                        Finding(
                            line=issuer.line,
                            severity="error",
                            code="issuer-not-ca",
                            message=(
                                "issuer certificate {} ({}) does not have basicConstraints CA=true"
                            ).format(issuer.index, issuer.label()),
                        ),
                    )
                if issuer.key_usage is not None and "keyCertSign" not in issuer.key_usage:
                    _add_finding(
                        findings,
                        Finding(
                            line=issuer.line,
                            severity="error",
                            code="issuer-not-ca",
                            message=(
                                "issuer certificate {} ({}) keyUsage does not include keyCertSign"
                            ).format(issuer.index, issuer.label()),
                        ),
                    )
            if link.status == "invalid":
                if link.issuer == link.child:
                    _add_finding(
                        findings,
                        Finding(
                            line=child.line,
                            severity="error",
                            code="invalid-signature",
                            message="certificate {} ({}) self-signature does not verify: {}".format(
                                child.index, child.label(), link.detail
                            ),
                        ),
                    )
                else:
                    issuer = certs[link.issuer] if link.issuer is not None else child
                    _add_finding(
                        findings,
                        Finding(
                            line=child.line,
                            severity="error",
                            code="invalid-signature",
                            message=(
                                "certificate {} ({}) signature does not verify with issuer "
                                "certificate {} ({}): {}"
                            ).format(
                                child.index,
                                child.label(),
                                issuer.index,
                                issuer.label(),
                                link.detail,
                            ),
                        ),
                    )
            elif link.status == "unsupported":
                _add_finding(
                    findings,
                    Finding(
                        line=child.line,
                        severity="warning",
                        code="unsupported-signature",
                        message=(
                            "certificate {} ({}) signature {} could not be verified offline: {}"
                        ).format(
                            child.index, child.label(), child.signature_algorithm, link.detail
                        ),
                    ),
                )
        for position, index in enumerate(chain.certificates):
            cert = certs[index]
            if not cert.is_ca or cert.path_length is None:
                continue
            below = sum(1 for item in chain.certificates[1:position] if certs[item].is_ca)
            if below > cert.path_length:
                _add_finding(
                    findings,
                    Finding(
                        line=cert.line,
                        severity="error",
                        code="path-length",
                        message=(
                            "pathLenConstraint {} allows {} intermediate CA certificate(s) "
                            "below certificate {} but the chain has {}"
                        ).format(cert.path_length, cert.path_length, cert.index, below),
                    ),
                )

    if hostname is not None:
        leaves = [cert for cert in certs if not cert.is_ca]
        if not leaves:
            _add_finding(
                findings,
                Finding(
                    line=1,
                    severity="error",
                    code="no-leaf",
                    message=(
                        "hostname '{}' cannot be checked: the bundle has no end-entity "
                        "(non-CA) certificate"
                    ).format(hostname),
                ),
            )
        elif not any(matches_hostname(cert, hostname) for cert in leaves):
            names = []
            for cert in leaves:
                common = cert.subject.common_names()
                names.append(common[0] if common else "(no CN)")
            _add_finding(
                findings,
                Finding(
                    line=leaves[0].line,
                    severity="error",
                    code="hostname-mismatch",
                    message=(
                        "hostname '{}' is not covered by any leaf certificate (leaves checked: {})"
                    ).format(hostname, ", ".join(names)),
                ),
            )

    deduplicated: Dict[Tuple[int, str, str], Finding] = {}
    for finding in findings:
        key = (finding.line, finding.code, finding.message)
        existing = deduplicated.get(key)
        if existing is None or (existing.severity != "error" and finding.severity == "error"):
            deduplicated[key] = finding
    ordered_findings = tuple(
        sorted(deduplicated.values(), key=lambda item: (item.line, item.code, item.message))
    )
    return Analysis(
        bundle=bundle,
        at=at,
        hostname=hostname,
        chains=chains,
        findings=ordered_findings,
    )


def inventory_entries(bundle: Bundle, at: datetime) -> Tuple[InventoryEntry, ...]:
    """Return role and validity status for every certificate in bundle order."""
    entries = []
    for cert in bundle.certificates:
        status, _finding = expiry_status(cert, at)
        entries.append(InventoryEntry(certificate=cert, role=cert.role(), status=status))
    return tuple(entries)


def stats_for(analysis: Analysis) -> Stats:
    """Aggregate counts for the stats command."""
    certs = analysis.bundle.certificates
    statuses = Counter()
    for cert in certs:
        status, _finding = expiry_status(cert, analysis.at)
        statuses[status] += 1
    leaves = sum(1 for cert in certs if not cert.is_ca)
    roots = sum(1 for cert in certs if cert.is_ca and cert.self_issued())
    intermediates = sum(1 for cert in certs if cert.is_ca and not cert.self_issued())
    signature_algorithms = Counter(cert.signature_algorithm for cert in certs)
    key_algorithms = Counter(cert.public_key.algorithm for cert in certs)
    errors, warnings, total = analysis.summary()
    earliest = min((cert.not_after for cert in certs), default=None)
    return Stats(
        bundle=analysis.bundle.path,
        certificates=len(certs),
        leaves=leaves,
        intermediates=intermediates,
        roots=roots,
        expired=statuses["expired"],
        expiring_soon=statuses["expiring-soon"],
        not_yet_valid=statuses["not-yet-valid"],
        invalid_validity=statuses["invalid-validity"],
        valid=statuses["valid"],
        chains=len(analysis.chains),
        signature_algorithms=dict(sorted(signature_algorithms.items())),
        key_algorithms=dict(sorted(key_algorithms.items())),
        errors=errors,
        warnings=warnings,
        findings=total,
        earliest_expiry=earliest,
    )


def _identity(cert: Certificate) -> Tuple[object, int]:
    return (cert.subject.canonical(), cert.serial)


def _diff_fields(old: Certificate, new: Certificate) -> Tuple[DiffField, ...]:
    candidates = [
        ("not_before", format_time(old.not_before), format_time(new.not_before)),
        ("not_after", format_time(old.not_after), format_time(new.not_after)),
        ("signature_algorithm", old.signature_algorithm, new.signature_algorithm),
        ("public_key", old.public_key.summary(), new.public_key.summary()),
        ("san", _san_text(old), _san_text(new)),
        ("is_ca", str(old.is_ca).lower(), str(new.is_ca).lower()),
    ]
    fields = [
        DiffField(field=name, old=before, new=after)
        for name, before, after in candidates
        if before != after
    ]
    if not fields:
        fields.append(DiffField(field="fingerprint", old=old.fingerprint, new=new.fingerprint))
    return tuple(fields)


def diff_bundles(old: Bundle, new: Bundle) -> DiffResult:
    """Compare two valid bundles by subject and serial number."""
    old_map: Dict[Tuple[object, int], Certificate] = {}
    for cert in old.certificates:
        old_map.setdefault(_identity(cert), cert)
    new_map: Dict[Tuple[object, int], Certificate] = {}
    for cert in new.certificates:
        new_map.setdefault(_identity(cert), cert)
    changes: List[DiffChange] = []
    for cert in old.certificates:
        key = _identity(cert)
        if old_map[key] is not cert:
            continue
        if key not in new_map:
            changes.append(
                DiffChange(
                    kind="removed",
                    subject=cert.subject.display(),
                    serial=cert.serial_hex,
                    old_index=cert.index,
                    new_index=None,
                )
            )
            continue
        replacement = new_map[key]
        if replacement.fingerprint != cert.fingerprint:
            changes.append(
                DiffChange(
                    kind="changed",
                    subject=replacement.subject.display(),
                    serial=replacement.serial_hex,
                    old_index=cert.index,
                    new_index=replacement.index,
                    fields=_diff_fields(cert, replacement),
                )
            )
    for cert in new.certificates:
        key = _identity(cert)
        if new_map[key] is not cert:
            continue
        if key not in old_map:
            changes.append(
                DiffChange(
                    kind="added",
                    subject=cert.subject.display(),
                    serial=cert.serial_hex,
                    old_index=None,
                    new_index=cert.index,
                )
            )
    return DiffResult(
        old_path=old.path,
        new_path=new.path,
        old_count=len(old.certificates),
        new_count=len(new.certificates),
        changes=tuple(changes),
    )
