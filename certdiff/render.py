"""Text and JSON rendering for certdiff commands."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from certdiff import __version__
from certdiff.analyze import (
    expiry_status,
    format_time,
    inventory_entries,
    stats_for,
)
from certdiff.model import (
    Analysis,
    Bundle,
    Certificate,
    Chain,
    DiffResult,
    Finding,
    InventoryEntry,
    PublicKey,
    Stats,
)


def plural(count: int, singular: str, plural_form: Optional[str] = None) -> str:
    """Format a count with a singular or plural noun."""
    word = singular if count == 1 else (plural_form or singular + "s")
    return "{} {}".format(count, word)


def _role_text(role: str) -> str:
    return {
        "leaf": "leaf",
        "intermediate": "intermediate CA",
        "root": "root CA",
    }.get(role, role)


def _base(command: str) -> Dict[str, Any]:
    return {"tool": "certdiff", "version": __version__, "command": command}


def _key_dict(key: PublicKey) -> Dict[str, Any]:
    return {"algorithm": key.algorithm, "bits": key.bits, "curve": key.curve}


def _extensions_text(cert: Certificate) -> str:
    if not cert.extensions:
        return "(none)"
    parts = []
    for extension in cert.extensions:
        marker = "*" if extension.critical else ""
        parts.append("{}{}({})".format(extension.name, marker, extension.summary))
    return "; ".join(parts)


def _certificate_dict(entry: InventoryEntry) -> Dict[str, Any]:
    cert = entry.certificate
    return {
        "index": cert.index,
        "line": cert.line,
        "subject": cert.subject.display(),
        "issuer": cert.issuer.display(),
        "serial": cert.serial_hex,
        "version": cert.version,
        "role": entry.role,
        "status": entry.status,
        "not_before": format_time(cert.not_before),
        "not_after": format_time(cert.not_after),
        "signature_algorithm": cert.signature_algorithm,
        "public_key": _key_dict(cert.public_key),
        "is_ca": cert.is_ca,
        "path_length": cert.path_length,
        "key_usage": list(cert.key_usage) if cert.key_usage is not None else None,
        "extended_key_usage": list(cert.extended_key_usage),
        "san_dns": list(cert.san_dns),
        "san_ips": list(cert.san_ips),
        "sha256": cert.fingerprint,
        "extensions": [
            {
                "oid": extension.oid,
                "name": extension.name,
                "critical": extension.critical,
                "summary": extension.summary,
            }
            for extension in cert.extensions
        ],
    }


def inventory_to_dict(bundle: Bundle, at: Any) -> Dict[str, Any]:
    data = _base("inventory")
    data["bundle"] = bundle.path
    data["at"] = format_time(at)
    data["certificates"] = [_certificate_dict(entry) for entry in inventory_entries(bundle, at)]
    return data


def render_inventory(bundle: Bundle, at: Any) -> str:
    entries = inventory_entries(bundle, at)
    lines = [
        "Bundle: {}".format(bundle.path),
        "Certificates: {}".format(len(entries)),
        "Reference time: {}".format(format_time(at)),
        "",
    ]
    for entry in entries:
        cert = entry.certificate
        lines.extend(
            [
                "[{}] line {}: {}".format(cert.index, cert.line, cert.subject.display()),
                "    role: {}, status: {}".format(_role_text(entry.role), entry.status),
                "    serial: {}, version: {}".format(cert.serial_hex, cert.version),
                "    validity: {} to {}".format(
                    format_time(cert.not_before), format_time(cert.not_after)
                ),
                "    issuer: {}".format(cert.issuer.display()),
                "    signature: {}".format(cert.signature_algorithm),
                "    public key: {}".format(cert.public_key.summary()),
                "    extensions: {}".format(_extensions_text(cert)),
                "    sha256: {}".format(cert.fingerprint),
            ]
        )
    return "\n".join(lines) + "\n"


def _chain_dict(chain: Chain) -> Dict[str, Any]:
    return {
        "leaf": chain.leaf,
        "complete": chain.complete,
        "ordered": chain.ordered,
        "certificates": list(chain.certificates),
        "links": [
            {
                "child": link.child,
                "issuer": link.issuer,
                "status": link.status,
                "detail": link.detail,
            }
            for link in chain.links
        ],
    }


def chain_to_dict(analysis: Analysis) -> Dict[str, Any]:
    data = _base("chain")
    data["bundle"] = analysis.bundle.path
    data["at"] = format_time(analysis.at)
    data["chains"] = [_chain_dict(chain) for chain in analysis.chains]
    return data


def _link_text(link: Any, certs: List[Certificate]) -> str:
    if link.status == "missing":
        return "issuer missing: {}".format(link.detail)
    if link.status == "loop":
        return "chain loop: {}".format(link.detail)
    if link.status == "invalid":
        if link.issuer == link.child:
            return "self-signature invalid: {}".format(link.detail)
        return "signature invalid: {}".format(link.detail)
    if link.status == "unsupported":
        return "signature unsupported: {}".format(link.detail)
    if link.issuer == link.child:
        return "self-signature verified"
    issuer = certs[link.issuer]
    return "signature verified by certificate {} ({})".format(issuer.index, issuer.label())


def render_chain(analysis: Analysis) -> str:
    certs = analysis.bundle.certificates
    lines = [
        "Bundle: {}".format(analysis.bundle.path),
        "Reference time: {}".format(format_time(analysis.at)),
        "Chains: {}".format(len(analysis.chains)),
    ]
    for number, chain in enumerate(analysis.chains, start=1):
        leaf = certs[chain.leaf]
        lines.append("")
        lines.append("Chain {}: leaf certificate {} ({})".format(number, leaf.index, leaf.label()))
        lines.append("  complete: {}".format("yes" if chain.complete else "no"))
        lines.append(
            "  bundle order: {}".format(
                "leaf first, root last"
                if chain.ordered
                else "not leaf-first (issuer appears before subject)"
            )
        )
        for position, (index, link) in enumerate(zip(chain.certificates, chain.links)):
            cert = certs[index]
            status, _finding = expiry_status(cert, analysis.at)
            lines.append(
                "  [{}] certificate {} ({}): {}, {}".format(
                    position,
                    cert.index,
                    cert.label(),
                    _role_text(cert.role()),
                    status,
                )
            )
            lines.append("      {}".format(_link_text(link, certs)))
    return "\n".join(lines) + "\n"


def _finding_dict(finding: Finding) -> Dict[str, Any]:
    return {
        "line": finding.line,
        "severity": finding.severity,
        "code": finding.code,
        "message": finding.message,
    }


def _summary_dict(analysis: Analysis) -> Dict[str, int]:
    errors, warnings, total = analysis.summary()
    return {"errors": errors, "warnings": warnings, "total": total}


def check_to_dict(analysis: Analysis) -> Dict[str, Any]:
    data = _base("check")
    data["bundle"] = analysis.bundle.path
    data["at"] = format_time(analysis.at)
    data["hostname"] = analysis.hostname
    data["certificates"] = len(analysis.bundle.certificates)
    data["chains"] = [_chain_dict(chain) for chain in analysis.chains]
    data["findings"] = [_finding_dict(finding) for finding in analysis.findings]
    data["summary"] = _summary_dict(analysis)
    return data


def render_check(analysis: Analysis) -> str:
    if not analysis.findings:
        return "no findings ({}, {})\n".format(
            plural(len(analysis.bundle.certificates), "certificate"),
            plural(len(analysis.chains), "chain"),
        )
    lines = []
    for finding in analysis.findings:
        lines.append(
            "{}:{}: {} {}: {}".format(
                analysis.bundle.path,
                finding.line,
                finding.severity,
                finding.code,
                finding.message,
            )
        )
    errors, warnings, total = analysis.summary()
    lines.append(
        "{}: {}, {}".format(
            plural(total, "finding"),
            plural(errors, "error"),
            plural(warnings, "warning"),
        )
    )
    return "\n".join(lines) + "\n"


def _stats_dict_from(stats: Stats) -> Dict[str, Any]:
    return {
        "certificates": stats.certificates,
        "leaves": stats.leaves,
        "intermediates": stats.intermediates,
        "roots": stats.roots,
        "expired": stats.expired,
        "expiring_soon": stats.expiring_soon,
        "not_yet_valid": stats.not_yet_valid,
        "invalid_validity": stats.invalid_validity,
        "valid": stats.valid,
        "chains": stats.chains,
        "signature_algorithms": stats.signature_algorithms,
        "key_algorithms": stats.key_algorithms,
        "earliest_expiry": (
            format_time(stats.earliest_expiry) if stats.earliest_expiry is not None else None
        ),
        "findings": {
            "errors": stats.errors,
            "warnings": stats.warnings,
            "total": stats.findings,
        },
    }


def stats_to_dict(analysis: Analysis) -> Dict[str, Any]:
    stats = stats_for(analysis)
    data = _base("stats")
    data["bundle"] = stats.bundle
    data["at"] = format_time(analysis.at)
    data.update(_stats_dict_from(stats))
    return data


def _counts_text(counts: Dict[str, int]) -> str:
    if not counts:
        return "none"
    return ", ".join("{}={}".format(name, counts[name]) for name in sorted(counts))


def render_stats(analysis: Analysis) -> str:
    stats = stats_for(analysis)
    lines = [
        "Bundle stats: {}".format(stats.bundle),
        "Reference time: {}".format(format_time(analysis.at)),
        "Certificates: {}".format(stats.certificates),
        "Leaves: {}".format(stats.leaves),
        "Intermediates: {}".format(stats.intermediates),
        "Roots: {}".format(stats.roots),
        "Expired: {}".format(stats.expired),
        "Expiring soon: {}".format(stats.expiring_soon),
        "Not yet valid: {}".format(stats.not_yet_valid),
        "Invalid validity: {}".format(stats.invalid_validity),
        "Valid: {}".format(stats.valid),
        "Chains: {}".format(stats.chains),
        "Signature algorithms: {}".format(_counts_text(stats.signature_algorithms)),
        "Key algorithms: {}".format(_counts_text(stats.key_algorithms)),
        "Earliest expiry: {}".format(
            format_time(stats.earliest_expiry) if stats.earliest_expiry is not None else "none"
        ),
        "Findings: {} ({} errors, {} warnings)".format(
            stats.findings,
            stats.errors,
            stats.warnings,
        ),
    ]
    return "\n".join(lines) + "\n"


def diff_to_dict(result: DiffResult, at: Any) -> Dict[str, Any]:
    data = _base("diff")
    data["at"] = format_time(at)
    data["old"] = result.old_path
    data["new"] = result.new_path
    data["old_certificates"] = result.old_count
    data["new_certificates"] = result.new_count
    data["changed"] = bool(result.changes)
    data["changes"] = [
        {
            "kind": change.kind,
            "subject": change.subject,
            "serial": change.serial,
            "old_index": change.old_index,
            "new_index": change.new_index,
            "fields": [
                {"field": field.field, "old": field.old, "new": field.new}
                for field in change.fields
            ],
        }
        for change in result.changes
    ]
    return data


def render_diff(result: DiffResult) -> str:
    if not result.changes:
        return "no differences ({})\n".format(plural(result.old_count, "certificate"))
    lines = [
        "Diff: {} -> {}".format(result.old_path, result.new_path),
        "Certificates: {} -> {}".format(result.old_count, result.new_count),
        "Changes: {}".format(len(result.changes)),
        "",
    ]
    for change in result.changes:
        if change.kind == "added":
            lines.append(
                "+ added certificate {}: {} (serial {})".format(
                    change.new_index, change.subject, change.serial
                )
            )
        elif change.kind == "removed":
            lines.append(
                "- removed certificate {}: {} (serial {})".format(
                    change.old_index, change.subject, change.serial
                )
            )
        else:
            lines.append(
                "~ changed certificate {} -> {}: {} (serial {})".format(
                    change.old_index, change.new_index, change.subject, change.serial
                )
            )
            for field in change.fields:
                lines.append("    {}: {} -> {}".format(field.field, field.old, field.new))
    return "\n".join(lines) + "\n"
