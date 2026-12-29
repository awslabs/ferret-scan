#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# hook-version.sh: the scanner version the published pre-commit hook installs.
#
# .pre-commit-hooks.yaml tells pre-commit what to install for the hook:
#
#     additional_dependencies: ['ferret-scan==X.Y.Z']
#
# Until #1315 the line named `ferret-scan` with no version. pre-commit then installed whatever was
# newest on PyPI when it built the hook's environment, so `rev:` pinned the hook's definition and
# not the scanner: hooks pinned to v2.8.0, v2.9.0 and v2.9.1 all ran scanner 2.9.1, and one `rev:`
# could block a commit on one machine and pass it on another.
#
# A tag's tree has to name the tag's own version, and nothing in the tree knows the version before
# the tag exists. So the line is written by a commit before the tag (`set`), and every workflow a
# release tag starts runs `check-tag` as its first step and stops when the line names another
# version, before anything is built or published. A release whose hook names an older scanner would
# be the same defect again, and quieter. scripts/hookversion tests this script and that wiring.
#
# A maintainer does not run `set` here: scripts/release-version.sh (`make set-release-version
# VERSION=X.Y.Z`) calls it, and writes the same version into every `rev:` and image tag the README
# and the guides tell a user to copy.
#
# Usage:
#   hook-version.sh show [<file>]              print the version the hook file pins
#   hook-version.sh check [<file>]             the file pins one plain version, and nothing else
#   hook-version.sh check-tag <tag> [<file>]   ... and it is the version of <tag> (vX.Y.Z)
#   hook-version.sh set <version> [<file>]     write the pin (X.Y.Z or vX.Y.Z)
#   <file> defaults to .pre-commit-hooks.yaml at the root of this repository.
#
# Exit status: 0 yes; 1 the file does not pin what was asked; 2 the arguments, the file, the tag or
# the version cannot be used, and nothing was written.
#
# The one line shape this script reads and writes is the one above: a single-quoted
# `ferret-scan==X.Y.Z` alone in a flow list. Any other `additional_dependencies` line (a second
# package, a range, a block list) is not a pin this script can vouch for, and fails `check`.
set -euo pipefail

usage() {
    cat >&2 << 'EOF'
usage: hook-version.sh show [<file>]
       hook-version.sh check [<file>]
       hook-version.sh check-tag <tag> [<file>]
       hook-version.sh set <version> [<file>]
EOF
}

# fail <status> <message>: one annotated line (GitHub shows it on the run), then the status.
fail() {
    echo "::error title=hook scanner pin::$2" >&2
    exit "$1"
}

plain_version='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'

# read_pin <file>: sets $pinned to the one version the file pins, or fails: on a file with no
# additional_dependencies line, with one this script does not read, or with two releases.
#
# It sets a variable and is never called inside $( ). bash turns `set -e` off inside a command
# substitution, so a `fail` in there ends the substitution and not the script: the caller would go
# on with an empty version and answer "yes".
pinned=""
read_pin() {
    local file=$1 lines bad versions
    [ -f "$file" ] || fail 2 "no hook file at '$file'"
    lines=$(grep -E '^[[:space:]]*additional_dependencies:' "$file" || true)
    [ -n "$lines" ] || fail 1 "$file has no additional_dependencies line: the hook would install no scanner"
    bad=$(grep -v -E "^[[:space:]]*additional_dependencies: \['ferret-scan==${plain_version}'\]\$" <<< "$lines" || true)
    if [ -n "$bad" ]; then
        bad=$(head -n 1 <<< "$bad" | sed 's/^[[:space:]]*//')
        fail 1 "$file does not pin the scanner to one release: '$bad'. Write the line with: make set-release-version VERSION=X.Y.Z"
    fi
    versions=$(sed -E "s/^.*'ferret-scan==(${plain_version})'.*\$/\1/" <<< "$lines" | sort -u)
    if ! [[ "$versions" =~ ^${plain_version}$ ]]; then
        fail 1 "$file pins more than one scanner version: $(tr '\n' ' ' <<< "$versions")"
    fi
    pinned=$versions
}

default_file() {
    echo "$(cd "$(dirname "$0")/.." && pwd)/.pre-commit-hooks.yaml"
}

cmd=${1:-}
case "$cmd" in
show | check)
    [ "$#" -le 2 ] || { usage; exit 2; }
    file=${2:-$(default_file)}
    read_pin "$file"
    if [ "$cmd" = show ]; then
        echo "$pinned"
    else
        echo "the hook installs ferret-scan==$pinned"
    fi
    ;;
check-tag)
    [ "$#" -ge 2 ] && [ "$#" -le 3 ] || { usage; exit 2; }
    tag=$2
    file=${3:-$(default_file)}
    # A pre-release tag (v2.10.0-rc1) is refused: PyPI names its version another way (2.10.0rc1),
    # and passing it unchecked would release a hook that names an older scanner.
    [[ "$tag" =~ ^v${plain_version}$ ]] || fail 2 "'$tag' is not a release tag this script knows (vX.Y.Z)"
    read_pin "$file"
    if [ "$pinned" != "${tag#v}" ]; then
        fail 1 "tag $tag: the hook file pins ferret-scan==$pinned, so a hook pinned with rev: $tag would run scanner $pinned. This job stops here and has published nothing. Write the pin on main (make set-release-version VERSION=X.Y.Z), merge it, and tag that commit; a tag that was pushed should not be moved, so use the next version number."
    fi
    echo "tag $tag: the hook installs ferret-scan==$pinned"
    ;;
set)
    [ "$#" -ge 2 ] && [ "$#" -le 3 ] || { usage; exit 2; }
    version=${2#v}
    file=${3:-$(default_file)}
    [[ "$version" =~ ^${plain_version}$ ]] || fail 2 "'$2' is not a release version (X.Y.Z)"
    [ -f "$file" ] || fail 2 "no hook file at '$file'"
    lines=$(grep -E '^[[:space:]]*additional_dependencies:' "$file" || true)
    [ -n "$lines" ] || fail 2 "$file has no additional_dependencies line to write"
    # Only a line that names the scanner alone is rewritten: pinned, or not pinned yet.
    bad=$(grep -v -E "^[[:space:]]*additional_dependencies: \['ferret-scan(==[^'[:space:]]*)?'\]\$" <<< "$lines" || true)
    if [ -n "$bad" ]; then
        fail 2 "$file has a line this script does not write: '$(head -n 1 <<< "$bad" | sed 's/^[[:space:]]*//')'"
    fi
    tmp=$(mktemp)
    trap 'rm -f -- "$tmp"' EXIT
    awk -v pin="additional_dependencies: ['ferret-scan==${version}']" '
        /^[ \t]*additional_dependencies:/ {
            match($0, /^[ \t]*/)
            print substr($0, 1, RLENGTH) pin
            next
        }
        { print }
    ' "$file" > "$tmp"
    # Written in place, so the file keeps its mode; and only when something changes.
    if ! cmp -s -- "$tmp" "$file"; then
        cat -- "$tmp" > "$file"
    fi
    echo "$file: the hook installs ferret-scan==$version"
    ;;
*)
    usage
    exit 2
    ;;
esac
