#!/usr/bin/env bash
# Fail when CITATION.cff does not name the version being released.
# usage: .github/scripts/check-citation.sh v0.4.20
set -euo pipefail

tag="${1:?usage: $(basename "$0") vX.Y.Z}"
cd "$(dirname "$0")/../.."
cited=$(sed -nE 's/^version: "(.*)"$/\1/p' CITATION.cff)
if [ "v$cited" != "$tag" ]; then
  echo "error: the tag is $tag but CITATION.cff cites version '$cited'." >&2
  echo "Run .github/scripts/bump-version.sh $tag in the release commit, then tag it." >&2
  exit 1
fi
echo "CITATION.cff cites $tag"
