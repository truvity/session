#!/usr/bin/env bash
#
# The website, made from docs/ (mkdocs.yaml). CI and people build it this one way.
#
#   hack/site.sh build [OUT]       build strictly into OUT (default dist/site): a broken link fails the build
#   hack/site.sh serve [ADDRESS]   show it on this machine and rebuild on a change (default 127.0.0.1:8000)
#
# SITE_ATOOM_LINK=true makes the word atoom on the start page a link (mkdocs.yaml, extra.atoom_link). Without it, the default,
# the build fails when any page links to that address.
#
# It needs curl and the python3 of devbox.json. The Python packages are pinned in hack/site/requirements.txt and Mermaid, which
# draws the diagrams, below. Both are fetched once into dist/. The site itself loads nothing from another host.
set -euo pipefail
cd "$(dirname "$0")/.."

mermaid_version=11.17.2
mermaid_sha256=581ed7d74bd9048d0e3a91363927d72ef22942d7722546b27f7cc29e35390eb8

tools=dist/site-tools
venv="$tools/venv-$(sha256sum hack/site/requirements.txt | cut -c1-12)"
mermaid="$tools/mermaid.min.js"

if [ ! -f "$venv/ready" ]; then
    rm -rf "$venv"
    mkdir -p "$tools"
    python3 -m venv "$venv"
    "$venv/bin/pip" install --quiet --disable-pip-version-check --only-binary :all: --no-deps --require-hashes \
        -r hack/site/requirements.txt
    touch "$venv/ready"
fi

if ! echo "$mermaid_sha256  $mermaid" | sha256sum -c --status 2>/dev/null; then
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    curl -fsSL "https://registry.npmjs.org/mermaid/-/mermaid-$mermaid_version.tgz" -o "$work/mermaid.tgz"
    tar -xzf "$work/mermaid.tgz" -C "$work" package/dist/mermaid.min.js package/LICENSE
    echo "$mermaid_sha256  $work/package/dist/mermaid.min.js" | sha256sum -c --quiet
    cp "$work/package/LICENSE" "$tools/mermaid.LICENSE.txt"
    cp "$work/package/dist/mermaid.min.js" "$mermaid"
fi

# The theme's own notice about MkDocs 2, on every build.
export NO_MKDOCS_2_WARNING=1
# No __pycache__ beside hack/site/hooks.py.
export PYTHONDONTWRITEBYTECODE=1

case "${1:-build}" in
build)
    out=$(realpath -m "${2:-dist/site}")
    "$venv/bin/mkdocs" build --strict --clean --site-dir "$out"
    echo "the site is in $out"
    ;;
serve)
    exec "$venv/bin/mkdocs" serve --dev-addr "${2:-127.0.0.1:8000}"
    ;;
*)
    echo "usage: hack/site.sh build [OUT] | serve [ADDRESS]" >&2
    exit 2
    ;;
esac
