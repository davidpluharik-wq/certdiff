#!/usr/bin/env bash
# Publish certdiff 0.1.0 to github.com/davidpluharik-wq/certdiff.
#
# Safe to run twice: each step checks whether it already happened. It never
# force-pushes and never touches any other repository.

set -euo pipefail

cd "$(dirname "$0")"

REPO="davidpluharik-wq/certdiff"
DESCRIPTION="Offline X.509 chain auditor for PEM bundles: expiry windows, weak signature algorithms, chain order and hostname mismatch."
TOPICS='{"names":["x509","certificate","tls","pem","chain","security","cli","audit"]}'
TAG="v0.1.0"

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
ok()  { printf '  ok  %s\n' "$*"; }
skip() { printf '  --  %s\n' "$*"; }

say "Checking local repository"
if [ "$(git branch --show-current)" != "main" ] || [ -n "$(git status --porcelain)" ]; then
  echo "  Publish requires main with all changes committed." >&2
  exit 1
fi
EXPECTED_REMOTE="https://github.com/$REPO.git"
if [ "$(git remote get-url --push origin)" != "$EXPECTED_REMOTE" ]; then
  echo "  Expected origin push URL: $EXPECTED_REMOTE" >&2
  exit 1
fi
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  if [ "$(git rev-parse "$TAG^{commit}")" != "$(git rev-parse HEAD)" ]; then
    echo "  $TAG points to a different commit; review the release version before publishing." >&2
    exit 1
  fi
fi

say "Checking authentication"
LOGIN=$(gh api user --jq .login)
if [ "$LOGIN" != "davidpluharik-wq" ]; then
  echo "  Logged in as $LOGIN, expected davidpluharik-wq." >&2
  echo "  Run: gh auth login -h github.com" >&2
  exit 1
fi
ok "authenticated as $LOGIN"

say "Checking the repository exists"
if gh repo view "$REPO" >/dev/null 2>&1; then
  ok "repository exists"
else
  gh repo create "$REPO" --public --description "$DESCRIPTION"
  ok "created public repository $REPO"
fi

say "Pushing main"
git push -u origin main
ok "main pushed"

say "Setting repository metadata"
DESCRIPTION_JSON=${DESCRIPTION//\\/\\\\}
gh api -X PATCH "repos/$REPO" -f description="$DESCRIPTION_JSON" >/dev/null
ok "description set"
gh api -X PUT "repos/$REPO/topics" --input - <<<"$TOPICS" >/dev/null
ok "8 topics set"

say "Tagging $TAG"
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
  skip "tag $TAG already exists locally"
else
  git tag -a "$TAG" -m "certdiff 0.1.0"
  ok "tagged $TAG"
fi
git push origin "$TAG"
ok "tag pushed"

say "Creating the release"
if gh release view "$TAG" -R "$REPO" >/dev/null 2>&1; then
  skip "release $TAG already exists"
else
  gh release create "$TAG" --verify-tag -R "$REPO" --title "certdiff 0.1.0" --notes-file - <<'NOTES'
First release. Audits X.509 certificate bundles offline: expiry windows,
chain order and completeness, signature verification, weak algorithms and
hostname matching; zero runtime dependencies.

### What it does

- `certdiff inventory BUNDLE` prints subject, issuer, serial, validity window,
  status, role, algorithms, extensions and SHA-256 fingerprint for every
  certificate in file order.
- `certdiff chain BUNDLE` builds a chain from every end-entity certificate,
  verifies signatures offline and reports completeness and bundle order.
- `certdiff check BUNDLE [--hostname NAME]` reports 18 finding codes:
  `parse-error`, `expired`, `not-yet-valid`, `invalid-validity`,
  `expiring-soon`, `weak-signature`, `weak-key`, `algorithm-mismatch`,
  `duplicate-certificate`, `missing-issuer`, `chain-loop`, `chain-order`,
  `issuer-not-ca`, `invalid-signature`, `unsupported-signature`,
  `path-length`, `no-leaf` and `hostname-mismatch`.
- `certdiff stats BUNDLE` prints role, validity, chain, algorithm, earliest
  expiry and finding counts.
- `certdiff diff OLD NEW` reports certificates added, removed or changed by
  subject and serial number.
- Options `--json` and `--at TIMESTAMP` (before or after the subcommand),
  `--hostname NAME` for `check`, and `--version`.
- Exit codes: 0 clean or completed, 1 findings reported by `check` or
  differences reported by `diff`, 2 usage, I/O or unparseable-bundle errors.

### Notes

- Python 3.9+, zero runtime dependencies, MIT licensed.
- Read-only and offline: reads PEM bundles only, writes nothing, starts no
  subprocesses, resolves no DNS names and opens no sockets.
- Deterministic synthetic example bundles under `examples/`; the checked-in
  suite covers PEM/DER parsing, RSA PKCS#1 v1.5, RSA-PSS and ECDSA verification,
  chain analysis, findings, rendering, the CLI and the example generator on a
  matrix for Python 3.9, 3.11, 3.13 and 3.14.
NOTES
  ok "release published"
fi

say "Done"
printf '  repo     https://github.com/%s\n' "$REPO"
printf '  release  https://github.com/%s/releases/tag/%s\n' "$REPO" "$TAG"
printf '  actions  https://github.com/%s/actions\n' "$REPO"
cat <<'NEXT'

Next: wait for CI to finish on Python 3.9, 3.11, 3.13 and 3.14. Once it is green,
add this line under the first heading in README.md and commit:

  [![CI](https://github.com/davidpluharik-wq/certdiff/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/davidpluharik-wq/certdiff/actions/workflows/ci.yml)

Only add the badge if the run passed; a red badge is worse than no badge.
NEXT
