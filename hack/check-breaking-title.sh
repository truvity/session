#!/usr/bin/env bash
#
# Fail when a pull request's title marks a breaking change ("feat!: ...") and the Unreleased section of the CHANGELOG does not:
# the automatic release reads only the CHANGELOG (hack/release-hold.sh), and would release the change as a patch.
#
#   hack/check-breaking-title.sh TITLE [CHANGELOG.md]
set -euo pipefail
title=$1
[[ "$title" =~ ^[a-z]+(\([^\)]*\))?!: ]] || exit 0
[ "$(bash "$(dirname "$0")/release-hold.sh" "${2:-CHANGELOG.md}")" = "hold=true" ] || {
    echo "::error file=CHANGELOG.md::the title says breaking (\"!\"): mark the entry under Unreleased **Breaking**" >&2
    exit 1
}
