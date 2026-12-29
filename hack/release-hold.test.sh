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
expect true '## Unreleased\n\n- **BREAKING**: x.\n'
expect true '## Unreleased\n\n- Breaking: x.\n'
expect true '## Unreleased\n\n### breaking: x\n'
expect false '## Unreleased\n\n- Not breaking: nothing changes. A non-breaking: one too.\n'

# The check of a pull request's title: a "!" needs an entry that holds the release back.
title() {
    printf '%b' "$3" >"$file"
    if bash hack/check-breaking-title.sh "$2" "$file" >/dev/null 2>&1; then got=pass; else got=fail; fi
    [ "$got" = "$1" ] || { echo "check-breaking-title: want $1, got $got for: $2 / $3" >&2; exit 1; }
}
title fail 'feat!: x' '## Unreleased\n\n- A flag is added.\n'
title fail 'fix(chart)!: x' '## v0.1.0\n\n- **Breaking:** old.\n'
title pass 'build!: x' '## Unreleased\n\n- **Breaking** x.\n'
title pass 'fix: x!' '## Unreleased\n\n- A fix.\n'
echo "release-hold: ok"
