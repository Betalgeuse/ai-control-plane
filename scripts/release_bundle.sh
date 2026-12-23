#!/usr/bin/env bash
# AI Control Plane: release bundle for offline / restricted-network installs.
#
# Environments that forbid `curl | bash`, or cannot reach github.com from the installing computer, install from a
# release archive instead: this script writes the archive of a committed release and its SHA-256 checksum, to be
# carried in (reviewed, checksum-verified) and unpacked on the installing computer.
#
#   scripts/release_bundle.sh                 # archive of HEAD into ./dist
#   scripts/release_bundle.sh --ref v2.11.1   # archive of that tag or commit
#   scripts/release_bundle.sh --out /tmp/acp  # another output directory
#
# Output (NAME is ai-control-plane-<version of that ref>):
#   NAME.tar.gz          the tracked files of the ref under the folder NAME/ (git archive; nothing untracked, no .git,
#                        no deploy.*.env)
#   NAME.tar.gz.sha256   `sha256sum -c NAME.tar.gz.sha256` (macOS: shasum -a 256 -c) verifies the archive
#
# On the installing computer:
#   sha256sum -c NAME.tar.gz.sha256 && tar -xzf NAME.tar.gz && cd NAME
#   scripts/install.sh --preflight-only --project PROJECT_ID --caps-api-url https://CAPS_API_URL
#   scripts/install.sh --project PROJECT_ID --caps-api-url https://CAPS_API_URL --caps-api-project CAPS_PROJECT_ID
# See docs/install-requirements.md ("오프라인/사내망 설치") for what the install itself still needs to reach.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REF="HEAD"
OUT="$ROOT/dist"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --ref) [[ $# -ge 2 ]] || { echo "error: --ref needs a value" >&2; exit 2; }; REF="$2"; shift 2 ;;
    --out) [[ $# -ge 2 ]] || { echo "error: --out needs a value" >&2; exit 2; }; OUT="$2"; shift 2 ;;
    -h|--help) awk 'NR == 1 { next } /^#/ { sub(/^# ?/, ""); print; next } { exit }' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

command -v git >/dev/null 2>&1 || { echo "error: git is required" >&2; exit 1; }
[[ "$REF" =~ ^[A-Za-z0-9._/-]{1,80}$ && "$REF" != -* ]] || { echo "error: --ref must be a tag, branch or commit" >&2; exit 2; }
SHA="$(git -C "$ROOT" rev-parse --verify --quiet "${REF}^{commit}" || true)"
[[ "$SHA" =~ ^[0-9a-f]{40}$ ]] || { echo "error: ${REF} is not a commit of this checkout (git fetch --tags first?)" >&2; exit 1; }
VERSION="$(git -C "$ROOT" show "${SHA}:src/controlplane/__init__.py" 2>/dev/null \
  | sed -n 's/^__version__ = "\([0-9A-Za-z.+-]*\)".*/\1/p' | head -n 1)"
[[ -n "$VERSION" ]] || { echo "error: cannot read __version__ of ${REF}" >&2; exit 1; }
NAME="ai-control-plane-${VERSION}"

[[ -n "$OUT" ]] || { echo "error: --out must not be empty" >&2; exit 2; }
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
ARCHIVE="${OUT}/${NAME}.tar.gz"
git -C "$ROOT" archive --format=tar.gz --prefix="${NAME}/" -o "$ARCHIVE" "$SHA"
if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT" && sha256sum "${NAME}.tar.gz" >"${NAME}.tar.gz.sha256")
elif command -v shasum >/dev/null 2>&1; then
  (cd "$OUT" && shasum -a 256 "${NAME}.tar.gz" >"${NAME}.tar.gz.sha256")
else
  echo "error: sha256sum or shasum is required" >&2
  exit 1
fi
printf 'archive : %s\ncommit  : %s (%s)\nsha256  : %s\n' "$ARCHIVE" "$SHA" "$REF" "$(cut -d' ' -f1 <"${ARCHIVE}.sha256")"
printf 'verify  : cd %s && sha256sum -c %s.tar.gz.sha256\n' "$OUT" "$NAME"
