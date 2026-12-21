#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# release-version.sh: one release version in every place this repository tells a user to copy one.
#
# The repository names a release of ferret-scan in three kinds of place:
#
#   - the hook file, .pre-commit-hooks.yaml: the scanner the pre-commit hook installs
#     (additional_dependencies: ['ferret-scan==X.Y.Z']; read and written by scripts/hook-version.sh);
#   - a hook reference: `rev: vX.Y.Z` under `repo: https://github.com/awslabs/ferret-scan`, in the
#     README, the guides, the example configuration and the text the install scripts print;
#   - an image reference: public.ecr.aws/awslabs/ferret-scan:X.Y.Z in a guide (or the same image under
#     another registry alias, or on ghcr.io).
#
# The last two were moved by hand, in a pull request after each release, and by hand some were never
# moved (#1320): on 2026-12-16, with v2.9.1 released, one guide told CI users to pin image 1.10.0
# (33 releases old), another showed 1.2.3 (an image that was never published), and both install
# scripts printed `rev: v1.0.0` under a repository that does not exist. Nothing compared them. This
# script writes them all with one command, before the tag, together with the hook file (#1315), and
# `check` fails when any of them disagrees with it.
#
# Usage:
#   release-version.sh list             every place, as <file>:<line>: <version>
#   release-version.sh check [<tag>]    every place names the release the hook file pins; with <tag>
#                                       (vX.Y.Z), that release is also the tag's
#   release-version.sh set <version>    write <version> (X.Y.Z or vX.Y.Z) into the hook file and into
#                                       every place
#
# A place is found by its shape, in every file git tracks, and not from a list of files: a list is
# what the pull requests after each release were, and a list is how a guide is left behind. Not
# searched, each for its own reason:
#   CHANGELOG.md, changelog.d/   an entry quotes the pins of the release it was written for;
#   .pre-commit-config.yaml      the hooks this repository runs on its own commits, which its
#                                maintainers move when they choose to;
#   *.go, testdata/              tests and fixtures quote versions on purpose.
# Under `repo: .../awslabs/ferret-scan` a `rev:` that is not a release tag (`rev: main`) is not a
# place this script can write: `check` fails on it and `set` refuses, with nothing written.
#
# Exit status: 0 yes, or written; 1 a place disagrees, or none was found; 2 the arguments, a line
# or a file cannot be used, or the tracked files could not be searched. `set` looks at all of that
# before it writes anything.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
hook_script="$here/hook-version.sh"
hook_file="$root/.pre-commit-hooks.yaml"

usage() {
    cat >&2 << 'EOF'
usage: release-version.sh list
       release-version.sh check [<tag>]
       release-version.sh set <version>
EOF
}

fail() {
    echo "::error title=release version::$2" >&2
    exit "$1"
}

plain_version='(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'

# One pass over a file. mode=list prints a record for every place: <file> TAB <line> TAB <kind> TAB
# <what it names>, kind rev or image, or odd for a `rev:` under our repository that is not a
# release tag. mode=set prints the file with every place naming `new`.
#
# `ours` follows the nearest `repo:` line above: a `rev:` belongs to the repository named there, and
# a guide lists other hooks beside this one. The repository is named as GitHub serves it: in any
# case, over https or ssh (github.com:awslabs/...), with or without `.git`. The line may be YAML, or
# YAML inside the quotes of an `echo` or a `Write-Host` (the install scripts print an example), and
# the tag may be quoted (`rev: "v2.9.1"`); the quotes stay as they are.
#
# The program is POSIX awk: the runners and a Debian or Ubuntu machine run mawk, macOS its own awk.
# It is inside single quotes here, so it names that character as `quote`.
# shellcheck disable=SC2016  # the program is awk's: its $0 is the line, not this script's name
scan='
function token(s,   i, c) {
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == " " || c == "\t" || c == "\r" || c == "\"" || c == quote) break
    }
    return substr(s, 1, i - 1)
}
BEGIN {
    quote = sprintf("%c", 39)
    ours = 0
    rev_line = "^[ \t]*((echo|Write-Host)[ \t]+[\"" quote "])?[ \t]*rev:[ \t]*[\"" quote "]?"
}
{
    line = $0
    # The space added here ends a name that ends the line.
    if (line ~ /repo:/) ours = ((tolower(line) " ") ~ /github\.com(\/|:)awslabs\/ferret-scan(\.git)?[^a-z0-9_.-]/)

    if (ours && match(line, rev_line)) {
        head = substr(line, 1, RLENGTH)
        rest = substr(line, RLENGTH + 1)
        t = token(rest)
        if (t ~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/) {
            if (mode == "list") printf "%s\t%d\trev\t%s\n", file, FNR, substr(t, 2)
            else line = head "v" new substr(rest, length(t) + 1)
        } else if (mode == "list") {
            printf "%s\t%d\todd\t%s\n", file, FNR, t
        }
    }

    done = ""
    while (match(line, /(public\.ecr\.aws\/[a-z0-9_-]+|ghcr\.io\/awslabs)\/ferret-scan:(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)/)) {
        found = substr(line, RSTART, RLENGTH)
        after = substr(line, RSTART + RLENGTH)
        at = index(found, "ferret-scan:") + 12
        # A tag that goes on after the three numbers (2.9.1-rc1, 2.9.1.2) is another tag, not a release.
        longer = (after ~ /^[0-9A-Za-z_-]/ || after ~ /^\.[0-9]/)
        if (!longer && mode == "list") printf "%s\t%d\timage\t%s\n", file, FNR, substr(found, at)
        if (!longer && mode == "set") found = substr(found, 1, at - 1) new
        done = done substr(line, 1, RSTART - 1) found
        line = after
    }
    if (mode == "set") print done line
}'

# candidates: the tracked files that can hold a place, one a line. A name git has to quote (a
# double quote, a control character) comes out quoted, is then not a file `places` can read, and
# stops the command there: no file is passed over in silence.
candidates() {
    local status=0
    git -C "$root" rev-parse --is-inside-work-tree > /dev/null 2>&1 ||
        fail 2 "$root is not a git checkout: the places are looked for in the files git tracks"
    git -C "$root" -c core.quotePath=false grep -l -I -E 'rev:|ferret-scan:[0-9]' -- . \
        ':(exclude)CHANGELOG.md' ':(exclude)changelog.d/*' ':(exclude).pre-commit-config.yaml' \
        ':(exclude)*.go' ':(exclude)testdata/*' ':(exclude)*/testdata/*' || status=$?
    # 1 is `git grep` finding no file, which is for the caller to judge; above 1 it did not search.
    [ "$status" -le 1 ] || fail 2 "git grep ended with status $status: the tracked files were not searched"
}

# places: a record for every place in the repository (see `scan`).
places() {
    local f
    candidates | while IFS= read -r f; do
        awk -v mode=list -v file="$f" "$scan" "$root/$f" ||
            fail 2 "cannot read $f, a tracked file that may name a release"
    done
}

# hook_version: sets $pinned to the release the hook file pins, or ends the script as
# scripts/hook-version.sh says. Not called inside $( ), where `set -e` is off.
pinned=""
hook_version() {
    [ -f "$hook_script" ] || fail 2 "cannot find $hook_script, which reads the hook file"
    pinned=$(bash "$hook_script" show "$hook_file") || exit $?
}

cmd=${1:-}
case "$cmd" in
list)
    [ "$#" -eq 1 ] || { usage; exit 2; }
    places | awk -F '\t' '{ printf "%s:%s: %s%s\n", $1, $2, $4, ($3 == "odd" ? " (not a release tag)" : "") }'
    ;;
check)
    [ "$#" -le 2 ] || { usage; exit 2; }
    hook_version
    if [ "$#" -eq 2 ]; then
        bash "$hook_script" check-tag "$2" "$hook_file" > /dev/null
    fi
    found=$(places)
    [ -n "$found" ] || fail 1 "found no place that names a release, where the README has one: the search of scripts/release-version.sh no longer finds them"
    wrong=0
    while IFS=$'\t' read -r file line kind names; do
        if [ "$kind" = odd ]; then
            echo "::error file=$file,line=$line,title=release version::$file:$line: \`rev: $names\` is not a release tag (vX.Y.Z); the hook installs ferret-scan==$pinned" >&2
            wrong=$((wrong + 1))
        elif [ "$names" != "$pinned" ]; then
            echo "::error file=$file,line=$line,title=release version::$file:$line names $names; the hook installs ferret-scan==$pinned. Write every place with: make set-release-version VERSION=$pinned" >&2
            wrong=$((wrong + 1))
        fi
    done <<< "$found"
    total=$(wc -l <<< "$found" | tr -d '[:space:]')
    if [ "$wrong" -ne 0 ]; then
        echo "$wrong of $total places do not name the release the hook installs ($pinned)" >&2
        exit 1
    fi
    echo "$total places name ferret-scan $pinned, the release the hook installs${2:+, and it is the release of $2}"
    ;;
set)
    [ "$#" -eq 2 ] || { usage; exit 2; }
    version=${2#v}
    [[ "$version" =~ ^${plain_version}$ ]] || fail 2 "'$2' is not a release version (X.Y.Z)"
    found=$(places)
    [ -n "$found" ] || fail 1 "not written: found no place that names a release, where the README has one: the search of scripts/release-version.sh no longer finds them"
    odd=$(awk -F '\t' '$3 == "odd" { printf "%s:%s (rev: %s) ", $1, $2, $4 }' <<< "$found")
    [ -z "$odd" ] || fail 2 "not written: a \`rev:\` under this repository is not a release tag: $odd"
    [ -f "$hook_script" ] || fail 2 "cannot find $hook_script, which writes the hook file"
    bash "$hook_script" set "$version" "$hook_file"

    tmp=$(mktemp)
    trap 'rm -f -- "$tmp" "$tmp.whole"' EXIT
    files=0
    # Only the files that hold a place are rewritten, and each keeps its mode (written in place), its
    # line endings (a line is copied with whatever ends it) and its last byte: awk ends the last
    # line with a newline, which a file that had none must not gain.
    while IFS= read -r f; do
        [ -n "$f" ] || continue
        awk -v mode=set -v new="$version" "$scan" "$root/$f" > "$tmp"
        if [ -n "$(tail -c 1 -- "$root/$f")" ]; then
            printf '%s' "$(cat -- "$tmp")" > "$tmp.whole"
            mv -- "$tmp.whole" "$tmp"
        fi
        if ! cmp -s -- "$tmp" "$root/$f"; then
            cat -- "$tmp" > "$root/$f"
            files=$((files + 1))
            echo "$f"
        fi
    done <<< "$(cut -f 1 <<< "$found" | sort -u)"
    total=$(wc -l <<< "$found" | tr -d '[:space:]')
    echo "$total places name ferret-scan $version ($files files changed); review with: git diff"
    ;;
*)
    usage
    exit 2
    ;;
esac
