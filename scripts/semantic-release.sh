#!/usr/bin/env bash
# Semantic release automation: derive the next version from conventional commits
# on main, create the GitHub tag (release workflow publishes assets), and note
# release contents. Manual override: RELEASE_VERSION=v0.0.2.
set -euo pipefail
cd "$(dirname "$0")/.."
git config user.name >/dev/null 2>&1 || git config user.name "github-actions[bot]"
git config user.email >/dev/null 2>&1 || git config user.email "41898282+github-actions[bot]@users.noreply.github.com"

LATEST_TAG="$(git tag --list 'v*' --sort=-v:refname | head -n1 || true)"
if [ -n "${RELEASE_VERSION:-}" ]; then
  NEXT="$RELEASE_VERSION"
elif [ -z "$LATEST_TAG" ]; then
  NEXT="v0.0.1"
else
  RANGE="${LATEST_TAG}..HEAD"
  BASE="${LATEST_TAG#v}"
  MAJOR="${BASE%%.*}"; REST="${BASE#*.}"; MINOR="${REST%%.*}"; PATCH="${REST#*.}"
  if git log "$RANGE" --format=%s | grep -Eq '^(feat|feature)(\(.+\))?!?:|BREAKING CHANGE'; then
    NEXT="v${MAJOR}.$((MINOR+1)).0"
  elif git log "$RANGE" --format=%s | grep -Eq '^(feat|feature)(\(.+\))?:'; then
    NEXT="v${MAJOR}.$((MINOR+1)).0"
  elif git log "$RANGE" --format=%s | grep -Eq '^(fix|perf|refactor|revert)(\(.+\))?:'; then
    NEXT="v${MAJOR}.${MINOR}.$((PATCH+1))"
  else
    echo "No release-worthy conventional commits since $LATEST_TAG; skipping."
    exit 0
  fi
fi

if git rev-parse -q --verify "refs/tags/$NEXT" >/dev/null; then
  echo "Tag $NEXT already exists; nothing to release."
  exit 0
fi
NOTES="$(mktemp)"
{
  echo "## What's changed in $NEXT"
  if [ -n "$LATEST_TAG" ]; then
    git log "${LATEST_TAG}..HEAD" --pretty='- %s (%h)' | grep -Ev '^- (Merge pull request|Merge branch)'
  else
    echo "- Initial v0.0.1 release"
  fi
} > "$NOTES"
git tag -a "$NEXT" -m "LingoPack $NEXT"
git push origin "refs/tags/$NEXT"
gh release create "$NEXT" --title "LingoPack $NEXT" --notes-file "$NOTES" || gh release edit "$NEXT" --notes-file "$NOTES"
echo "Released $NEXT"
