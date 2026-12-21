#!/bin/bash

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


# Version management helper script
# Helps with version bumping and release management

set -euo pipefail

# Colors for output
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
RED='\033[0;31m'
NC='\033[0m' # No Color

print_status() {
    echo -e "${GREEN}✅${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}⚠️${NC} $1"
}

print_info() {
    echo -e "${BLUE}ℹ️${NC} $1"
}

print_error() {
    echo -e "${RED}❌${NC} $1"
}

# Get current version
get_current_version() {
    local tag=$(git describe --tags --abbrev=0 2>/dev/null || echo "v0.0.0")
    # Clean up any pre-release suffixes (e.g., v0.1.0-beta -> v0.1.0)
    echo "$tag" | sed 's/-.*$//'
}

# Subjects of the commits since the last tag, newest first, one per line.
#
# A commit's type is read from here and from nowhere else. Subjects used to come in one text with
# the bodies, "<short sha> <subject>" and then the body, with the sha as the mark of a subject
# line. A body line that starts with a word of hex letters and a space ("a fix(scan): entry would
# be ...", "bad feat(scan): entries ...") carries that mark too: such a line in a docs commit
# proposed a minor, and `status` listed body lines as commits.
get_subjects_since_tag() {
    local last_tag=$(get_current_version)
    git log "${last_tag}..HEAD" --no-merges --format='%s'
}

# Whole messages of the same commits, subject and body: where a breaking-change footer is looked
# for. A squash commit's body holds the messages of the commits it squashed, each unindented, so a
# footer of one of them starts a line here.
get_messages_since_tag() {
    local last_tag=$(get_current_version)
    git log "${last_tag}..HEAD" --no-merges --format='%B'
}

# The newest ten of those commits, "<short sha> <subject>" each, for `status` and the tag message.
#
# git cuts the list itself (-n 10). `... | head -10` closes the pipe after ten lines, the writer is
# ended by SIGPIPE when it has more to write, and under `set -o pipefail` that is the pipeline's
# status: with 37 commits since v2.9.0, `status` printed its list and ended there with exit 141.
get_recent_commits() {
    local last_tag=$(get_current_version)
    git log "${last_tag}..HEAD" --no-merges -n 10 --format='%h %s'
}

# Determine version bump type from conventional-commit subjects.
#
# The previous greps matched only UNSCOPED prefixes ("feat:", "fix!"), and every commit in this
# repository uses the scoped form ("fix(scope):", "fix(json, yaml, csv)!:"). Measured on
# 2026-09-23: twelve commits sat between v2.5.0 and HEAD, one of them breaking-flagged, and this
# function answered "none" — `make version-next` proposed the CURRENT tag. The release that
# followed was hand-cut as v2.5.1, shipping a breaking change under a patch bump.
#
# The scope group `(\([^)]*\))?` accepts both forms. Anchoring to the start of the subject stops a
# prefix inside prose — a subject QUOTING "feat:" — from counting as one. `!` before the colon is
# breaking regardless of type, per the conventional-commits spec. The footer is anchored to the
# start of a line of a message for the same reason: a sentence that names "BREAKING CHANGE:"
# proposed a major. A subject that IS the footer ("BREAKING CHANGE: drop the old flag") still
# does. BREAKING-CHANGE is the spec's other spelling of the footer.
#
# Each grep reads a here-string, never `echo "$text" | grep -q`. grep -q ends at its first match;
# echo, still writing a text larger than the pipe holds, is then ended by SIGPIPE, and under
# `set -o pipefail` the pipeline FAILS, so the branch that matched is not taken. Measured on
# 2026-12-16: 38 commits and 143 KB of messages sat between v2.9.0 and HEAD, 27 of them fix or
# perf, and this function answered "none" — `make version-next` proposed v2.9.0, the CURRENT tag.
# A match near the END of the text was still found (grep had read it all), so a long history with
# a breaking change in its newest commit and a feat in its oldest was proposed as a minor.
determine_bump_type() {
    local subjects=$(get_subjects_since_tag)
    local messages=$(get_messages_since_tag)

    if grep -qE '^[a-z]+(\([^)]*\))?!:' <<< "$subjects" || grep -qE '^BREAKING[ -]CHANGE:' <<< "$messages"; then
        echo "major"
    elif grep -qE '^feat(\([^)]*\))?:' <<< "$subjects"; then
        echo "minor"
    elif grep -qE '^(fix|perf|refactor)(\([^)]*\))?:' <<< "$subjects"; then
        echo "patch"
    else
        echo "none"
    fi
}

# Calculate next version
calculate_next_version() {
    local current_version=$(get_current_version)
    local bump_type=$(determine_bump_type)
    local version_number=${current_version#v}

    # Handle version parsing more robustly
    if [[ "$version_number" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
        local MAJOR=${BASH_REMATCH[1]}
        local MINOR=${BASH_REMATCH[2]}
        local PATCH=${BASH_REMATCH[3]}
    else
        # Fallback for malformed versions
        local MAJOR=0
        local MINOR=1
        local PATCH=0
    fi

    case $bump_type in
        major) echo "v$((MAJOR+1)).0.0" ;;
        minor) echo "v${MAJOR}.$((MINOR+1)).0" ;;
        patch) echo "v${MAJOR}.${MINOR}.$((PATCH+1))" ;;
        none) echo "$current_version" ;;
    esac
}

# Show version status
show_status() {
    echo "📊 Version Status"
    echo "================="

    local current_version=$(get_current_version)
    local next_version=$(calculate_next_version)
    local bump_type=$(determine_bump_type)

    print_info "Current version: $current_version"
    print_info "Next version: $next_version"
    print_info "Bump type: $bump_type"

    echo ""
    echo "📝 Commits since last tag:"
    get_recent_commits

    if [ "$bump_type" = "none" ]; then
        print_warning "No significant changes found - no release needed"
    else
        print_status "Ready for $bump_type release: $next_version"
    fi
}

# require_hook_pin <version> <commit>: the commit about to be tagged, or pushed as a tag, names that
# version as the scanner the pre-commit hook installs (#1315).
#
# A hook pinned with `rev: vX.Y.Z` installs the scanner .pre-commit-hooks.yaml names at that tag,
# so the file has to name X.Y.Z there. Every workflow a release tag starts checks it and publishes
# nothing when it names another version; by then the tag is public and its number is spent. Asked
# here, before the tag exists, the answer costs nothing: write the version
# (`make set-release-version VERSION=X.Y.Z`), merge that, and tag the merged commit.
#
# The file is read from the commit, not from the working tree, which this script does not require to
# be clean. A repository with no hook file at that commit publishes no hook, and nothing is asked.
require_hook_pin() {
    local version="$1" commit="$2" hook_script file pinned
    git cat-file -e "${commit}:.pre-commit-hooks.yaml" 2>/dev/null || return 0

    hook_script="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/hook-version.sh"
    if [ ! -f "$hook_script" ]; then
        print_error "Cannot find $hook_script, which reads the version the pre-commit hook installs"
        return 1
    fi
    file=$(mktemp)
    git show "${commit}:.pre-commit-hooks.yaml" > "$file"
    if ! pinned=$(bash "$hook_script" show "$file"); then
        rm -f -- "$file"
        print_error ".pre-commit-hooks.yaml at $commit does not pin the scanner to one release, so $version cannot be released from it"
        return 1
    fi
    rm -f -- "$file"
    if [ "$pinned" != "${version#v}" ]; then
        print_error "The pre-commit hook file at $commit installs ferret-scan==$pinned, not ${version#v}: a hook pinned with rev: $version would run scanner $pinned, and the release workflows publish nothing from such a tag."
        print_info "Run: make set-release-version VERSION=${version#v}, merge that change, and tag the merged commit."
        return 1
    fi
}

# Create release tag
create_tag() {
    local version="$1"
    local current_version=$(get_current_version)

    if [ "$version" = "$current_version" ]; then
        print_warning "Version $version already exists"
        return 1
    fi

    if ! require_hook_pin "$version" HEAD; then
        print_error "No tag was created"
        return 1
    fi

    print_info "Creating tag: $version"

    # Create annotated tag with changelog
    local commits=$(get_recent_commits)
    git tag -a "$version" -m "Release $version

Changes in this release:
$commits"

    print_status "Tag $version created locally"
    print_info "Push with: git push origin $version"
}

# Push tag and trigger release
push_and_release() {
    local version="$1"

    # Asked of git by name. `git tag -l | grep -q` is the pipeline determine_bump_type explains: with
    # more tag names than the pipe holds and the wanted one early in the list, git is ended by
    # SIGPIPE and an existing tag reads as missing.
    if ! git rev-parse -q --verify "refs/tags/$version" >/dev/null; then
        print_error "Tag $version does not exist locally"
        return 1
    fi

    # A tag made by hand (`git tag`) did not pass create_tag: asked again of the tagged commit.
    if ! require_hook_pin "$version" "refs/tags/$version"; then
        print_error "The tag was not pushed"
        return 1
    fi

    print_info "Pushing tag: $version"
    git push origin "$version"

    print_status "Tag pushed! GitLab CI will now build and release automatically"
    # CI_PIPELINE_URL is set only inside a pipeline. Unset, `set -u` ended the script on the next
    # line with exit 1, AFTER the tag was pushed: the release was under way and the command said
    # it had failed.
    if [ -n "${CI_PIPELINE_URL:-}" ]; then
        print_info "Monitor progress at: $CI_PIPELINE_URL"
    fi
}

# Main command handling
#
# No `local` in this block: it is not inside a function, where bash refuses the word ("local: can
# only be used in a function") and `set -e` ends the script. `bump`, `release` and `push` with no
# version each began with one, so none of the three ever got past its first line.
case "${1:-status}" in
    "status")
        show_status
        ;;
    "next")
        calculate_next_version
        ;;
    "bump-type")
        # The type alone: major, minor, patch or none. For a caller that has to say which it is and
        # what to do with none (scripts/create-release.sh, #1313), so that it asks this script and
        # does not read the commits a second time with rules of its own.
        determine_bump_type
        ;;
    "check-pin")
        # Whether HEAD may be tagged as <version>: for a caller that creates the tag itself
        # (scripts/create-release.sh), so that it asks this script and keeps no rule of its own.
        if [ -z "${2:-}" ]; then
            print_error "Usage: $0 check-pin <version>"
            exit 1
        fi
        require_hook_pin "$2" HEAD
        ;;
    "bump")
        next_version=$(calculate_next_version)
        bump_type=$(determine_bump_type)

        if [ "$bump_type" = "none" ]; then
            print_warning "No significant changes found - no release needed"
            exit 0
        fi

        create_tag "$next_version"
        ;;
    "release")
        next_version=$(calculate_next_version)
        bump_type=$(determine_bump_type)

        if [ "$bump_type" = "none" ]; then
            print_warning "No significant changes found - no release needed"
            exit 0
        fi

        create_tag "$next_version"
        push_and_release "$next_version"
        ;;
    "tag")
        if [ -z "${2:-}" ]; then
            print_error "Usage: $0 tag <version>"
            exit 1
        fi
        create_tag "$2"
        ;;
    "push")
        if [ -z "${2:-}" ]; then
            next_version=$(calculate_next_version)
            push_and_release "$next_version"
        else
            push_and_release "$2"
        fi
        ;;
    *)
        echo "🏷️  Version Helper"
        echo "================="
        echo ""
        echo "Usage: $0 <command>"
        echo ""
        echo "Commands:"
        echo "  status    - Show current version status and next version"
        echo "  next      - Show next version number"
        echo "  bump-type - Show what the commits since the last tag call for: major, minor, patch or none"
        echo "  check-pin <ver> - Check that HEAD names <ver> as the scanner the pre-commit hook installs"
        echo "  bump      - Create next version tag locally"
        echo "  release   - Create and push next version tag (triggers CI)"
        echo "  tag <ver> - Create specific version tag locally"
        echo "  push [ver]- Push version tag (triggers CI release)"
        echo ""
        echo "Examples:"
        echo "  $0 status           # Show version status"
        echo "  $0 release          # Create and release next version"
        echo "  $0 tag v1.2.3       # Create specific version tag"
        echo "  $0 push v1.2.3      # Push specific version tag"
        exit 1
        ;;
esac
