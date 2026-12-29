#!/usr/bin/env bash
#
# Prints hold=true when the automatic release must not cut a version (decision 0067): the first section of the CHANGELOG is
# `## Unreleased` and marks a change **Breaking**. The shared workflow would release it as the next patch, and before 1.0 a
# breaking change raises the minor version. A person then releases it with a pull request `chore: release vX.Y.0`.
#
#   hack/release-hold.sh [CHANGELOG.md]
set -euo pipefail
awk '
    /^## / { n++; unreleased = (n == 1 && /^## Unreleased/) }
    unreleased && /\*\*Breaking/ { hold = 1 }
    END { print "hold=" (hold ? "true" : "false") }
' "${1:-CHANGELOG.md}"
