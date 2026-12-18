# Changelog

## 0.1.0 — 2026-12-18

Initial release.

- `certdiff inventory BUNDLE` lists every certificate in file order with
  subject, issuer, serial, version, role, validity status, algorithms, public
  key, extensions and SHA-256 fingerprint.
- `certdiff chain BUNDLE` builds a chain from every end-entity certificate,
  verifies signatures offline, and reports completeness and bundle order.
- `certdiff check BUNDLE [--hostname NAME]` reports expiry, validity,
  algorithm, duplicate, chain, path-length and hostname findings using 18 finding codes.
- `certdiff stats BUNDLE` summarises roles, validity states, chains,
  algorithms, earliest expiry and findings.
- `certdiff diff OLD NEW` reports certificates added, removed or changed by
  canonical subject and serial number.
- `--json` emits stable JSON for every command; `--at TIMESTAMP` sets the
  reference time; `--hostname NAME` checks DNS names and IP addresses.
- Exit codes: 0 clean or completed, 1 findings reported by `check` or differences reported by `diff`, 2 usage, I/O or unparseable-bundle errors
  with `certdiff: <message>` on stderr and empty stdout.
- Strict DER and X.509 parsing, RSA PKCS#1 v1.5, RSA-PSS and ECDSA P-256,
  P-384 and P-521 signature verification in pure Python.
- Deterministic synthetic example bundles under `examples/`; CI runs the test
  matrix for Python 3.9, 3.11, 3.13 and 3.14 plus docs and lint jobs.
- Python 3.9+, zero runtime dependencies, 206 unit tests; MIT licensed.
- Read-only and offline: reads PEM bundles only, writes nothing, starts no subprocesses, never resolves DNS names and opens no sockets.
