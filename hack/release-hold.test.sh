#!/usr/bin/env bash
# The rule of hack/release-hold.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
file=$(mktemp)
trap 'rm -f "$file"' EXIT
expect() {
    printf '%b' "$2" >"$file"
    got=$(bash hack/release-hold.sh "$file")
    [ "$got" = "hold=$1" ] || { echo "release-hold: want hold=$1, got $got for: $2" >&2; exit 1; }
}
expect true '## Unreleased\n\n- **Breaking** for a start that does x.\n\n## v0.1.0\n'
expect false '## Unreleased\n\n- A flag is added. Not breaking.\n\n## v0.1.0\n\n- **Breaking:** old.\n'
expect false '## v0.2.0 - 2026-01-01\n\n- **Breaking:** declared by a person.\n\n## v0.1.0\n'
echo "release-hold: ok"
