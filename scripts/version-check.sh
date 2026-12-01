#!/usr/bin/env sh
# SemVer gate for MailOS (SemVer 2.0.0).
# VERSION is SoT; release tags must be vMAJOR.MINOR.PATCH matching VERSION.
set -eu

ROOT="${1:-.}"
cd "$ROOT"

if [ ! -f VERSION ]; then
  echo "VERSION file missing" >&2
  exit 1
fi

FILE_VER="$(tr -d '[:space:]' < VERSION | sed 's/^v//')"
case "$FILE_VER" in
  *.*.*) ;;
  *)
    echo "Invalid VERSION: $FILE_VER (want MAJOR.MINOR.PATCH)" >&2
    exit 1
    ;;
esac

# Reject prerelease / build metadata in VERSION SoT (keep releases clean).
if ! printf '%s' "$FILE_VER" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "Invalid VERSION: $FILE_VER (want MAJOR.MINOR.PATCH only)" >&2
  exit 1
fi

TAG="$(git describe --tags --exact-match HEAD 2>/dev/null || true)"
if [ -n "$TAG" ]; then
  TAG_VER="$(printf '%s' "$TAG" | sed 's/^v//')"
  if ! printf '%s' "$TAG_VER" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
    echo "Release tag must be vMAJOR.MINOR.PATCH, got: $TAG" >&2
    exit 1
  fi
  if [ "$TAG_VER" != "$FILE_VER" ]; then
    echo "Git tag $TAG != VERSION $FILE_VER. Bump VERSION before tagging." >&2
    exit 1
  fi
  echo "release OK: v${FILE_VER} (tag ${TAG})"
else
  echo "dev build OK: ${FILE_VER} (no release tag on HEAD)"
fi
