#!/usr/bin/env bash
# Move the release version in the two files a test compares:
#   caddywaf.go   const wafVersionDefault
#   CITATION.cff  version and date-released
# Run it while preparing the release commit, before the tag: the tagged tree is
# what people cite, so a bump made after the tag would leave the old version in it.
#
# usage: .github/scripts/bump-version.sh v0.4.20 [YYYY-MM-DD]
#
# The date defaults to today in UTC and must be the one of the CHANGELOG section.
# The CHANGELOG and the versions shown in README.md and docs/ are edited by hand.
set -euo pipefail

version="${1:-}"
date="${2:-$(date -u +%F)}"
if ! [[ "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || ! [[ "$date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "usage: $(basename "$0") vX.Y.Z [YYYY-MM-DD]" >&2
  exit 2
fi

cd "${WAF_ROOT:-$(dirname "$0")/../..}"

# replace FILE PATTERN LINE: rewrite the one line that matches, or fail.
replace() {
  local file="$1" pattern="$2" line="$3" n
  n=$(grep -cE "$pattern" "$file" || true)
  if [ "$n" != 1 ]; then
    echo "error: $file has $n lines matching $pattern, expected 1" >&2
    exit 1
  fi
  sed -E "s/$pattern/$line/" "$file" > "$file.tmp"
  cat "$file.tmp" > "$file"
  rm -f "$file.tmp"
}

replace caddywaf.go '^const wafVersionDefault = ".*"$' "const wafVersionDefault = \"$version\""
replace CITATION.cff '^version: .*$' "version: \"${version#v}\""
replace CITATION.cff '^date-released: .*$' "date-released: \"$date\""
echo "caddywaf.go and CITATION.cff are at $version ($date)"
