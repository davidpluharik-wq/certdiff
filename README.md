# certdiff

[![CI](https://github.com/davidpluharik-wq/certdiff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/certdiff/actions/workflows/ci.yml)

Offline X.509 chain auditor for PEM bundles. `certdiff` reads a PEM file,
verifies certificate signatures locally, checks expiry windows, weak
signature algorithms, chain order and hostname coverage, and compares two
bundles without OpenSSL, a network connection or any third-party package.

## Purpose

Answer four questions about a certificate bundle without contacting a CA, a
trust store or the network:

- Which certificates are in the file, in what order, and for what roles?
- Do the chains they form verify, are they complete, and are they ordered
  leaf first and root last?
- Are any certificates expired, not yet valid, expiring soon, weak, duplicated
  or structurally suspicious?
- Does a leaf certificate cover a hostname or IP address, and what changed
  between two bundles?

## Problem

`openssl verify` verifies one chain against a trust store, and `openssl x509`
prints one certificate at a time. Neither gives a compact, scriptable audit of
a whole PEM bundle: which leaf belongs to which chain, whether the bundle is
in leaf-first order, which signature uses SHA-1, whether an intermediate is
missing, or how two certificate bundles differ. certdiff fills that gap with
one offline tool and one stable JSON shape.

## Features

- Strict DER parser and X.509 field parser written in pure Python.
- PEM scanning for `CERTIFICATE` blocks with per-block parse problems reported
  by line number; other PEM labels are ignored.
- Offline signature verification for RSA PKCS#1 v1.5 (MD2, MD5, SHA-1,
  SHA-224, SHA-256, SHA-384, SHA-512), RSA-PSS and ECDSA on P-256, P-384 and
  P-521.
- Chain building from every end-entity certificate, with issuer matching by
  canonical distinguished name, loop detection, missing issuer detection,
  bundle order checks, CA and `keyCertSign` checks and path-length checks.
- Validity status at a fixed reference time: valid, expiring soon (30 days),
  expired, not yet valid and invalid validity windows.
- Hostname matching against SAN DNS names, wildcard DNS names, SAN IP
  addresses and the subject CN fallback when no SAN is present.
- Bundle diffing by subject and serial number with changed fields.
- Text output for terminals and stable JSON for scripts via `--json`.
- Deterministic synthetic example bundles checked in under `examples/`.
- Eighteen finding codes: `parse-error`, `expired`, `not-yet-valid`,
  `invalid-validity`, `expiring-soon`, `weak-signature`, `weak-key`,
  `algorithm-mismatch`, `duplicate-certificate`, `missing-issuer`,
  `chain-loop`, `chain-order`, `issuer-not-ca`, `invalid-signature`,
  `unsupported-signature`, `path-length`, `no-leaf` and
  `hostname-mismatch`.

## How it works

1. The bundle is read as UTF-8 and scanned line by line for
   `-----BEGIN CERTIFICATE-----` blocks. Each block is base64-decoded and
   parsed as strict DER.
2. The certificate model extracts version, serial, signature algorithm,
   issuer, validity, subject, public key and the common X.509 extensions:
   basicConstraints, keyUsage, extendedKeyUsage, subjectAltName,
   subjectKeyIdentifier and authorityKeyIdentifier.
3. Chain building starts at each non-CA certificate. Issuers are matched by
   canonical name (attributes sorted within an RDN and case-folded with
   whitespace collapsed). If the first name match does not verify, other
   matching fresh candidates are tried. A self-issued certificate ends the
   chain and is verified with its own key.
4. Findings from expiry, algorithms, keys, duplicates, chains, path length and
   the optional hostname check are deduplicated and sorted by line, code and
   message.
5. `diff` matches certificates by canonical subject and serial number and
   compares SHA-256 fingerprints.

## Requirements

- Python 3.9 or newer.
- No third-party packages; the standard library only.
- No OpenSSL binary, network access or trust store is used at runtime.

## Installation

From a checkout:

```sh
python3 -m pip install .
```

Or run it directly without installing:

```sh
python3 -m certdiff --version
```

The installed console command is `certdiff`. Python 3.9+ is supported; the
current release is 0.1.0.

## Quick start

The example bundles under `examples/` are synthetic certificates with fixed
validity windows, so every `--at` output below is reproducible.

```sh
certdiff check examples/clean.pem --at 2026-12-18T00:00:00Z --hostname www.example.test
```

```console
$ certdiff check examples/clean.pem --at 2026-12-18T00:00:00Z --hostname www.example.test
no findings (3 certificates, 1 chain)
```

An ECDSA P-256 chain with a wildcard SAN:

```console
$ certdiff check examples/ecdsa.pem --at 2026-12-18T00:00:00Z --hostname api.wild.example.test
no findings (2 certificates, 1 chain)
```

The `issues.pem` bundle is intentionally bundled root first and contains a
1024-bit RSA key, a SHA-1 signature, an expired leaf and a leaf expiring
soon. Each finding starts with the file and the line of the certificate's
BEGIN marker; the command exits 1 when any finding is reported:

```console
$ certdiff check examples/issues.pem --at 2026-12-18T00:00:00Z --hostname www.example.test
examples/issues.pem:1: error path-length: pathLenConstraint 0 allows 0 intermediate CA certificate(s) below certificate 0 but the chain has 1
examples/issues.pem:1: warning weak-key: RSA public key is 1024 bits; use at least 2048 bits
examples/issues.pem:16: error chain-order: issuer certificate 0 (CN=Certdiff Legacy Root, O=Certdiff Examples) appears before certificate 1 (CN=Certdiff Legacy Intermediate, O=Certdiff Examples); order bundles leaf first, root last
examples/issues.pem:16: warning weak-signature: certificate is signed with weak algorithm RSA-SHA1 (SHA-1); use SHA-256 or stronger
examples/issues.pem:34: error chain-order: issuer certificate 1 (CN=Certdiff Legacy Intermediate, O=Certdiff Examples) appears before certificate 2 (CN=expired.example.test, O=Certdiff Examples); order bundles leaf first, root last
examples/issues.pem:34: error expired: certificate expired on 2026-12-01T00:00:00Z (17 days ago)
examples/issues.pem:34: error hostname-mismatch: hostname 'www.example.test' is not covered by any leaf certificate (leaves checked: expired.example.test, soon.example.test)
examples/issues.pem:56: error chain-order: issuer certificate 1 (CN=Certdiff Legacy Intermediate, O=Certdiff Examples) appears before certificate 3 (CN=soon.example.test, O=Certdiff Examples); order bundles leaf first, root last
examples/issues.pem:56: warning expiring-soon: certificate expires on 2027-01-01T00:00:00Z (14 days left)
9 findings: 6 errors, 3 warnings
```

A leaf whose issuer is missing, not yet valid, and does not cover the
requested hostname:

```console
$ certdiff check examples/missing.pem --at 2026-12-18T00:00:00Z --hostname www.example.test
examples/missing.pem:1: error hostname-mismatch: hostname 'www.example.test' is not covered by any leaf certificate (leaves checked: notyet.example.test)
examples/missing.pem:1: error missing-issuer: certificate 0 (CN=notyet.example.test, O=Certdiff Examples) has issuer CN=Certdiff Legacy Root, O=Certdiff Examples which is not in the bundle
examples/missing.pem:1: error not-yet-valid: certificate is not valid until 2027-01-01T00:00:00Z (14 days after the reference time)
3 findings: 3 errors, 0 warnings
```

Malformed blocks are reported as `parse-error` findings by `check`:

```console
$ certdiff check examples/broken.pem --at 2026-12-18T00:00:00Z
examples/broken.pem:2: error parse-error: invalid base64 in certificate block
1 finding: 1 error, 0 warnings
```

## CLI reference

```text
certdiff [--version] [--json] [--at TIMESTAMP] COMMAND ...
```

| Command | Arguments | Purpose |
|---|---|---|
| `inventory` | `BUNDLE` | Print every certificate's fields, role and validity status in file order |
| `chain` | `BUNDLE` | Build chains, verify issuer signatures, report completeness and order |
| `check` | `BUNDLE [--hostname NAME]` | Report expiry, chain, algorithm, duplicate and hostname findings |
| `stats` | `BUNDLE` | Print role, validity, chain, algorithm and finding counts |
| `diff` | `OLD NEW` | Report certificates added, removed or changed between bundles |

Options:

- `--json` emits JSON instead of text; it may be placed before or after the
  subcommand.
- `--at TIMESTAMP` sets the reference time as `YYYY-MM-DD` or
  `YYYY-MM-DDTHH:MM:SSZ` in UTC. The default is now UTC. It may be placed
  before or after the subcommand.
- `--hostname NAME` is accepted by `check` only and checks DNS names and IP
  addresses against end-entity certificates.
- `--version` prints `certdiff 0.1.0`.

Exit codes:

- `0` — `check` found no findings, or another command completed.
- `1` — `check` reported findings (including `parse-error`), or `diff` found
  differences.
- `2` — usage error, unreadable or non-UTF-8 file, no `CERTIFICATE` blocks, an
  invalid timestamp, an empty hostname, or a unparseable bundle given to
  `inventory`, `chain`, `stats` or `diff`. Errors go to stderr as
  `certdiff: <message>` with empty stdout.

`inventory`, `chain`, `stats` and `diff` require a bundle in which every
certificate block parses; the first problem is reported as
`<path>:<line>: <message>`. `check` is the exception: it reports parse
problems as `parse-error` findings and still exits 1.

Inventory output for the ECDSA bundle:

```console
$ certdiff inventory examples/ecdsa.pem --at 2026-12-18T00:00:00Z
Bundle: examples/ecdsa.pem
Certificates: 2
Reference time: 2026-12-18T00:00:00Z

[0] line 1: CN=ec.example.test, O=Certdiff Examples
    role: leaf, status: valid
    serial: 4002, version: 3
    validity: 2026-01-01T00:00:00Z to 2027-12-31T23:59:59Z
    issuer: CN=Certdiff EC Root CA, O=Certdiff Examples
    signature: ECDSA-SHA256
    public key: EC P-256 (256 bits)
    extensions: basicConstraints*(CA=false); keyUsage*(digitalSignature); extKeyUsage(serverAuth); subjectAltName(DNS:ec.example.test, DNS:*.wild.example.test); subjectKeyIdentifier(F1:D3:A6:E8:BD:D2:89:56:C1:FB:69:30:FD:9F:C2:D5:6E:E9:A0:EF); authorityKeyIdentifier(A7:3A:00:E5:9F:70:C5:B0:42:D8:DE:1F:1C:49:75:87:17:E9:B6:76)
    sha256: d26da7ae4197d9e716b45a3ab198fbb24685e2ee77561bb0f3745e479603a0dd
[1] line 14: CN=Certdiff EC Root CA, O=Certdiff Examples
    role: root CA, status: valid
    serial: 4001, version: 3
    validity: 2026-01-01T00:00:00Z to 2036-01-01T00:00:00Z
    issuer: CN=Certdiff EC Root CA, O=Certdiff Examples
    signature: ECDSA-SHA256
    public key: EC P-256 (256 bits)
    extensions: basicConstraints*(CA=true, pathlen=1); keyUsage*(keyCertSign, cRLSign); subjectKeyIdentifier(A7:3A:00:E5:9F:70:C5:B0:42:D8:DE:1F:1C:49:75:87:17:E9:B6:76); authorityKeyIdentifier(A7:3A:00:E5:9F:70:C5:B0:42:D8:DE:1F:1C:49:75:87:17:E9:B6:76)
    sha256: 557c753d37728a9a024d00e5f5ae49f00341de4b68427915f9a06718a0f45825
```

Chain output for the clean RSA bundle:

```console
$ certdiff chain examples/clean.pem --at 2026-12-18T00:00:00Z
Bundle: examples/clean.pem
Reference time: 2026-12-18T00:00:00Z
Chains: 1

Chain 1: leaf certificate 0 (CN=www.example.test, O=Certdiff Examples)
  complete: yes
  bundle order: leaf first, root last
  [0] certificate 0 (CN=www.example.test, O=Certdiff Examples): leaf, valid
      signature verified by certificate 1 (CN=Certdiff Test Intermediate CA, O=Certdiff Examples)
  [1] certificate 1 (CN=Certdiff Test Intermediate CA, O=Certdiff Examples): intermediate CA, valid
      signature verified by certificate 2 (CN=Certdiff Test Root CA, O=Certdiff Examples)
  [2] certificate 2 (CN=Certdiff Test Root CA, O=Certdiff Examples): root CA, valid
      self-signature verified
```

Statistics for the legacy bundle (without `--hostname`):

```console
$ certdiff stats examples/issues.pem --at 2026-12-18T00:00:00Z
Bundle stats: examples/issues.pem
Reference time: 2026-12-18T00:00:00Z
Certificates: 4
Leaves: 2
Intermediates: 1
Roots: 1
Expired: 1
Expiring soon: 1
Not yet valid: 0
Invalid validity: 0
Valid: 2
Chains: 2
Signature algorithms: RSA-SHA1=1, RSA-SHA256=3
Key algorithms: RSA=4
Earliest expiry: 2026-12-01T00:00:00Z
Findings: 8 (5 errors, 3 warnings)
```

An identical bundle produces no differences and exits 0:

```console
$ certdiff diff examples/clean.pem examples/clean.pem --at 2026-12-18T00:00:00Z
no differences (3 certificates)
```

Comparing different bundles lists removals first, then additions and changes,
and exits 1:

```console
$ certdiff diff examples/ecdsa.pem examples/clean.pem --at 2026-12-18T00:00:00Z
Diff: examples/ecdsa.pem -> examples/clean.pem
Certificates: 2 -> 3
Changes: 5

- removed certificate 0: CN=ec.example.test, O=Certdiff Examples (serial 4002)
- removed certificate 1: CN=Certdiff EC Root CA, O=Certdiff Examples (serial 4001)
+ added certificate 0: CN=www.example.test, O=Certdiff Examples (serial 1003)
+ added certificate 1: CN=Certdiff Test Intermediate CA, O=Certdiff Examples (serial 1002)
+ added certificate 2: CN=Certdiff Test Root CA, O=Certdiff Examples (serial 1001)
```

Version output:

```console
$ certdiff --version
certdiff 0.1.0
```

## Finding codes

| Code | Severity | Meaning |
|---|---|---|
| `parse-error` | error | A certificate block is empty, not valid base64, unterminated, mismatched or not valid X.509 DER |
| `invalid-validity` | error | `notBefore` is equal to or later than `notAfter` |
| `not-yet-valid` | error | Reference time is before `notBefore` |
| `expired` | error | Reference time is after `notAfter` |
| `expiring-soon` | warning | `notAfter` is within 30 days of the reference time |
| `weak-signature` | error / warning | MD2 or MD5 signature is an error; SHA-1 is a warning |
| `weak-key` | warning | RSA public key is smaller than 2048 bits |
| `algorithm-mismatch` | error | The TBS signature algorithm differs from the outer signature algorithm |
| `duplicate-certificate` | warning | A later certificate has the same SHA-256 fingerprint as an earlier one |
| `missing-issuer` | error | No certificate in the bundle has the child's issuer name |
| `chain-loop` | error | Following issuers revisits a certificate already in the chain |
| `chain-order` | error | An issuer appears before its child; bundles should be leaf first, root last |
| `issuer-not-ca` | error | Issuer lacks `basicConstraints CA=true` or has `keyUsage` without `keyCertSign` |
| `invalid-signature` | error | Signature verification failed, including an invalid self-signature |
| `unsupported-signature` | warning | EdDSA, DSA or an unknown algorithm could not be verified and was not treated as invalid |
| `path-length` | error | More intermediate CAs sit below a CA than its `pathLenConstraint` allows |
| `no-leaf` | error | `--hostname` was given but the bundle has no non-CA certificate |
| `hostname-mismatch` | error | No end-entity certificate covers the requested hostname or IP address |

Findings are deduplicated by line, code and message (preferring error
severity) and sorted by line, code and message.

## Hostname matching

- Hostnames are lowercased and one trailing dot is removed.
- IP literals are compared with SAN `iPAddress` entries only.
- When a SAN extension is present, DNS names are compared with SAN `dNSName`
  entries even if the SAN contains only IP entries; the subject CN is not
  consulted.
- When no SAN extension is present, subject common names are used as a
  fallback.
- A wildcard pattern `*.suffix` matches exactly one leftmost label, which may
  not be empty, may not contain a dot and must not be equal to the suffix
  aside from the wildcard. Any other `*` pattern never matches.

## Signature verification

- RSA PKCS#1 v1.5: MD2, MD5, SHA-1, SHA-224, SHA-256, SHA-384 and SHA-512.
  MD2/MD5 sign and verify but receive an error finding; SHA-1 receives a
  warning. Signature length must equal the issuer modulus size and the
  signature integer must be smaller than the modulus.
- RSA-PSS: MGF1 with the declared hash, salt length and trailer field 1;
  defaults are SHA-1, MGF1-SHA-1, salt 20 and trailer 1.
- ECDSA: P-256, P-384 and P-521 with SHA-1, SHA-256, SHA-384 or SHA-512.
  EC public keys must be named-curve uncompressed points on the curve.
- EdDSA, DSA and unknown signature algorithms are reported as unsupported
  (a warning) rather than invalid, because they are not verified offline.

## JSON output

Every command accepts `--json` and prints one JSON object. All responses have
`tool`, `version`, `command` and `at`; `inventory`, `chain`, `check` and
`stats` also have `bundle`, while `diff` has `old` and `new`. The `check`
response for `examples/missing.pem` with a hostname:

```json
{
  "tool": "certdiff",
  "version": "0.1.0",
  "command": "check",
  "bundle": "examples/missing.pem",
  "at": "2026-12-18T00:00:00Z",
  "hostname": "www.example.test",
  "certificates": 1,
  "chains": [
    {
      "leaf": 0,
      "complete": false,
      "ordered": true,
      "certificates": [
        0
      ],
      "links": [
        {
          "child": 0,
          "issuer": null,
          "status": "missing",
          "detail": "issuer CN=Certdiff Legacy Root, O=Certdiff Examples is not in the bundle"
        }
      ]
    }
  ],
  "findings": [
    {
      "line": 1,
      "severity": "error",
      "code": "hostname-mismatch",
      "message": "hostname 'www.example.test' is not covered by any leaf certificate (leaves checked: notyet.example.test)"
    },
    {
      "line": 1,
      "severity": "error",
      "code": "missing-issuer",
      "message": "certificate 0 (CN=notyet.example.test, O=Certdiff Examples) has issuer CN=Certdiff Legacy Root, O=Certdiff Examples which is not in the bundle"
    },
    {
      "line": 1,
      "severity": "error",
      "code": "not-yet-valid",
      "message": "certificate is not valid until 2027-01-01T00:00:00Z (14 days after the reference time)"
    }
  ],
  "summary": {
    "errors": 3,
    "warnings": 0,
    "total": 3
  }
}
```

The `check` object carries `hostname` (null when absent), `certificates`
(count), `chains`, `findings` with `line`, `severity`, `code` and `message`,
and `summary` with `errors`, `warnings` and `total`. `inventory` adds a
`certificates` list with parsed fields and extensions; `chain` adds `chains`
with `leaf`, `complete`, `ordered`, `certificates` and `links`; `stats` adds
counts, `signature_algorithms`, `key_algorithms`, `earliest_expiry` and
`findings`; `diff` adds `old_certificates`, `new_certificates`, `changed` and
`changes` with `fields`.

## Example bundles

| File | What it contains |
|---|---|
| `examples/clean.pem` | Leaf, intermediate and root RSA-2048 chain in leaf-first order using RSA-SHA256 |
| `examples/ecdsa.pem` | ECDSA P-256 leaf with `ec.example.test` and `*.wild.example.test` SANs, plus its root |
| `examples/issues.pem` | Root-first legacy bundle: RSA 1024 root, SHA-1 intermediate, expired leaf and soon-expiring leaf |
| `examples/missing.pem` | Not-yet-valid leaf with a missing issuer and a SAN that does not match `www.example.test` |
| `examples/broken.pem` | A malformed base64 certificate block for the parse-error example |

Regenerate the example directory at any time with `python3 tools/make_demo.py`
(the generator embeds the bytes and needs no OpenSSL or network) and verify
it with `python3 tools/make_demo.py --check`. `tests/data/` additionally holds
synthetic RSA-PSS, P-384 and P-521 bundles used by the signature tests.

## Security notes

- Read-only and offline: certdiff reads PEM files, writes nothing, starts no
  subprocesses, resolves no DNS names and opens no sockets.
- Inputs are untrusted bytes. The strict DER parser rejects non-minimal
  lengths, indefinite lengths, negative integers, malformed OIDs, invalid
  times, duplicate extensions and invalid EC points before they reach chain or
  crypto logic.
- Signature verification uses pure-Python modular arithmetic and compares
  expected values with `hmac.compare_digest` where applicable; it is intended
  for auditing bundles, not as a constant-time TLS implementation.
- No secrets are read, printed or stored; private keys are never parsed.

## Limitations

- Only signature algorithms listed above are verified; EdDSA, DSA and other
  algorithms yield `unsupported-signature` warnings.
- Certificate revocation (CRL, OCSP), name constraints, policy constraints,
  trust anchors, CT logs and chain building against external stores are out of
  scope.
- Only `CERTIFICATE` PEM blocks are parsed; PKCS#7, DER bundles, encrypted
  keys and certificate requests are ignored.
- RSA keys smaller than 2048 bits and SHA-1 signatures are reported but still
  verified so legacy bundles can be inspected.
- Expiry windows depend on the reference time; pass `--at` for deterministic
  output.

## Development

Run the checked-in test suite with:

```sh
python3 -m unittest discover -s tests -t .
```

The checked-in test suite has 206 tests.

The tests are deterministic and standard-library only. `tools/make_demo.py
--check` verifies that `examples/` matches the embedded generator output, and
`scripts/check_readme.py` replays every console block in this file and
compares its output byte for byte. Formatting and linting use ruff with line
length 100, target Python 3.9, rules E/F/I/B and E501 ignored:

```sh
python3 tools/make_demo.py --check
python3 scripts/check_readme.py
ruff check .
ruff format --check .
```

CI runs the test suite on Python 3.9, 3.11, 3.13 and 3.14, checks examples and
README output on Python 3.12, and runs ruff.

## License

MIT. See [LICENSE](LICENSE).
