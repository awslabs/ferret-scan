#!/usr/bin/env bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
#
# attach-release-asset.sh: put one file on a GitHub release under a given asset name, and end with
# exit 0 only when the release serves exactly those bytes. The job release-sbom of
# .github/workflows/docker-multiarch.yml runs it on a tag; the guards are here, not in the workflow,
# so that scripts/releaseasset/attach_release_asset_test.go can break each one.
#
# Why it exists. The release of v2.9.1 was published without its SBOM. anchore/sbom-action built the
# file, stored it as a workflow artifact, and then asked the REST API for that artifact back in order
# to attach it; the API answered "Not Found". The same step, at the same commit of the action, had
# attached the SBOM of v2.9.0 five days earlier. The step was `continue-on-error`, so the step, the
# job and the run all read "success", and the release had 9 assets where v2.9.0 has 10. Two things
# are different here: the outcome is what the release serves, downloaded again and compared byte for
# byte, and a run that cannot reach that outcome fails.
#
# Usage: attach-release-asset.sh <owner/repo> <tag> <file> [<asset name>]
#   <asset name> defaults to the base name of <file>.
#   gh needs a token that may write the repository's contents (GH_TOKEN in a workflow).
#   ATTACH_ATTEMPTS        optional, default 10: how many times to look and upload.
#   ATTACH_PAUSE_SECONDS   optional, default 30: the pause between two attempts.
#   GITHUB_STEP_SUMMARY    optional; one line is appended when set.
#
# What it does, at most ATTACH_ATTEMPTS times:
#   1. Download the asset of that name from the release. Equal to the file: done, nothing is sent.
#      A second run of the job, or an asset somebody attached by hand, is left as it is.
#   2. Otherwise upload the file in place of any asset of that name. An upload that was cut short
#      leaves an asset behind that refuses the name to every later upload, and an asset with other
#      bytes is not the file this run was given: neither may stay.
#   3. Download it again and compare. Equal: done. Anything else: pause, and start again at 1.
# The release may not exist yet at the first attempt (another workflow creates it from the same tag
# push). That is one more way for step 1 and step 2 to fail, and it is retried like the others.
#
# Exit status: 0 the release serves the file; 1 it does not, after every attempt; 2 the arguments or
# the file cannot be used, and nothing was sent.
set -euo pipefail

usage() {
    echo "usage: $0 <owner/repo> <tag> <file> [<asset name>]" >&2
}

# fail <status> <message>: one annotated line on the run, then the status.
fail() {
    echo "::error title=release asset::$2" >&2
    exit "$1"
}

if [ "$#" -lt 3 ] || [ "$#" -gt 4 ]; then
    usage
    exit 2
fi

repo=$1
tag=$2
file=$3
name=${4:-$(basename -- "$file")}
attempts=${ATTACH_ATTEMPTS:-10}
pause=${ATTACH_PAUSE_SECONDS:-30}

# Every value below reaches gh as an argument. A name is a glob to `gh release download --pattern`,
# so one with `*` would compare the file with some other asset; a value that starts with `-` would be
# read as an option. Both are refused here instead of quoted around there.
[[ "$repo" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail 2 "not an owner/repo: '$repo'"
[[ "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._+/-]*$ ]] || fail 2 "not a tag name this script sends: '$tag'"
[[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || fail 2 "not an asset name this script sends: '$name'"
[[ "$attempts" =~ ^[1-9][0-9]*$ ]] || fail 2 "ATTACH_ATTEMPTS is not a count: '$attempts'"
[[ "$pause" =~ ^[0-9]+$ ]] || fail 2 "ATTACH_PAUSE_SECONDS is not a number of seconds: '$pause'"
if [ ! -f "$file" ] || [ ! -s "$file" ]; then
    fail 2 "nothing to attach: '$file' is missing or empty (the step that writes it did not)"
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/send" "$work/got"
# gh names an asset after the file it is given, so the file is sent under the asset's name.
cp -- "$file" "$work/send/$name"

size=$(wc -c < "$file" | tr -d '[:space:]')
if command -v sha256sum > /dev/null 2>&1; then
    sum=$(sha256sum < "$file")
else
    sum=$(shasum -a 256 < "$file")
fi
sum=${sum%% *}

# last_line <log>: what gh said, on one line, for the run's log.
last_line() {
    local line=""
    if [ -s "$1" ]; then
        line=$(tail -n 1 -- "$1")
    fi
    echo "${line:-no message}"
}

# served: true when the release hands out an asset of that name with the bytes of the file.
# Otherwise $why says what was found instead.
why=""
served() {
    rm -f -- "$work/got/$name"
    if ! gh release download "$tag" --repo "$repo" --pattern "$name" --dir "$work/got" --clobber \
        > "$work/download.log" 2>&1; then
        why=$(last_line "$work/download.log")
        return 1
    fi
    if ! cmp -s -- "$work/got/$name" "$file"; then
        why="the asset of that name has other bytes ($(wc -c < "$work/got/$name" | tr -d '[:space:]') bytes)"
        return 1
    fi
}

done_ok() {
    echo "release $tag of $repo serves $name: $size bytes, sha256 $sum ($1)"
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "Release \`$tag\` serves \`$name\`: $size bytes, sha256 \`$sum\` ($1)." >> "$GITHUB_STEP_SUMMARY"
    fi
    exit 0
}

echo "attaching $name ($size bytes, sha256 $sum) to release $tag of $repo: up to $attempts attempts, $pause s apart"

attempt=1
while :; do
    if served; then
        done_ok "it was there already, attempt $attempt of $attempts"
    fi
    echo "attempt $attempt of $attempts: release $tag does not serve the file as $name: $why"

    if gh release upload "$tag" "$work/send/$name" --repo "$repo" --clobber > "$work/upload.log" 2>&1; then
        if served; then
            done_ok "uploaded on attempt $attempt of $attempts"
        fi
        echo "attempt $attempt of $attempts: the upload was accepted and the release still does not serve the file: $why"
    else
        echo "attempt $attempt of $attempts: the upload was refused: $(last_line "$work/upload.log")"
    fi

    if [ "$attempt" -ge "$attempts" ]; then
        break
    fi
    attempt=$((attempt + 1))
    sleep "$pause"
done

fail 1 "release $tag of $repo does not serve $name ($size bytes, sha256 $sum) after $attempts attempts; attach it by hand with: gh release upload $tag <file> --repo $repo"
