#!/bin/bash

# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0


# Manual release creation script
# Usage: ./scripts/create-release.sh [version]
#
# With no version, the version is the one scripts/version-helper.sh proposes from the commits since
# the last tag. This script adds what a release cut by hand needs around it: the branch and
# clean-tree checks, the prompt, and a patch when no commit calls for a release by its type (a
# dependency update, say), which the helper alone would not release. scripts/versionhelper tests
# both scripts.

set -euo pipefail

# The script that decides a version, beside this one.
HELPER="$(cd "$(dirname "$0")" && pwd)/version-helper.sh"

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

# Check if we're on main/master branch
CURRENT_BRANCH=$(git branch --show-current)
if [[ "$CURRENT_BRANCH" != "main" && "$CURRENT_BRANCH" != "master" ]]; then
    print_error "Must be on main or master branch to create releases"
    print_info "Current branch: $CURRENT_BRANCH"
    exit 1
fi

# Check for uncommitted changes
if ! git diff-index --quiet HEAD --; then
    print_error "You have uncommitted changes. Please commit or stash them first."
    git status --short
    exit 1
fi

# Get current version
LAST_TAG=$(git describe --tags --abbrev=0 2>/dev/null || echo "v0.1.0")
print_info "Current version: $LAST_TAG"

# Commits since the last tag: counted, and the ten newest listed, by git itself.
#
# The list used to be held in a variable and cut with `echo "$COMMITS" | head -10`. head closes the
# pipe after ten lines, echo is ended by SIGPIPE when it still has more to write than the pipe
# holds, and under `set -o pipefail` that is the pipeline's status: with 2,000 commits since the tag
# the script printed ten of them and ended there with exit 141, before it proposed anything (#1313).
COMMIT_COUNT=$(git rev-list --count --no-merges "${LAST_TAG}..HEAD")
if [ "$COMMIT_COUNT" -eq 0 ]; then
    print_warning "No new commits since last tag. Nothing to release."
    exit 0
fi
RECENT_COMMITS=$(git log "${LAST_TAG}..HEAD" --no-merges -n 10 --format='%h %s')

print_info "Commits since last tag ($COMMIT_COUNT, the newest first):"
echo "$RECENT_COMMITS"

# Determine version bump or use provided version
if [ -n "${1:-}" ]; then
    NEW_VERSION="$1"
    # Add 'v' prefix if not present
    if [[ ! "$NEW_VERSION" =~ ^v ]]; then
        NEW_VERSION="v$NEW_VERSION"
    fi
    print_info "Using provided version: $NEW_VERSION"
else
    # The version is scripts/version-helper.sh's to decide, not this script's (#1313).
    #
    # This script used to read the commits itself, with patterns of its own. They named unscoped
    # types (`feat:`, `fix!`), and every commit of this repository is scoped: `feat(scan): ...`
    # and the breaking `fix(json)!: ...` were both proposed as a patch, under "No conventional
    # commits found". They read subjects only, so a `BREAKING CHANGE:` footer was never seen. And
    # they matched anywhere, so a subject that quotes `feat:` in prose was a minor. The helper had
    # the same patterns until #723 and was fixed alone; two copies of one rule drift. There is one
    # copy now.
    if [ ! -f "$HELPER" ]; then
        print_error "Cannot find $HELPER, which decides the version. Give the version as an argument."
        exit 1
    fi
    if ! BUMP=$(bash "$HELPER" bump-type); then
        print_error "scripts/version-helper.sh could not read the commits since $LAST_TAG"
        exit 1
    fi
    case "$BUMP" in
        major) print_info "🚨 Major version bump detected (breaking changes)" ;;
        minor) print_info "✨ Minor version bump detected (new features)" ;;
        patch) print_info "🔧 Patch version bump detected (fixes/improvements)" ;;
        none) print_warning "No fix, feat, perf, refactor or breaking commit since $LAST_TAG, defaulting to patch bump" ;;
        *)
            print_error "scripts/version-helper.sh answered '$BUMP', which is not a bump type"
            exit 1
            ;;
    esac

    if [ "$BUMP" = "none" ]; then
        # The helper proposes no release for such a history. A release asked for by hand goes
        # ahead as a patch, and the prompt below is where it is declined.
        CLEAN_VERSION=${LAST_TAG#v}
        # Remove any pre-release suffixes
        CLEAN_VERSION=${CLEAN_VERSION%%-*}
        if [[ "$CLEAN_VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]]; then
            NEW_VERSION="v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3]+1))"
        else
            # Fallback for malformed versions
            NEW_VERSION="v0.1.1"
        fi
    elif ! NEW_VERSION=$(bash "$HELPER" next); then
        print_error "scripts/version-helper.sh could not propose a version"
        exit 1
    fi
    if [[ ! "$NEW_VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        print_error "scripts/version-helper.sh answered '$NEW_VERSION', which is not a version"
        exit 1
    fi
fi

print_info "🎯 New version will be: $NEW_VERSION"

# The commit about to be tagged has to name this version as the scanner the pre-commit hook
# installs (#1315): the release workflows publish nothing from a tag whose hook file names another
# version, and by then the tag's number is spent. The helper beside this script knows the rule; a
# copy of this script with no helper beside it asks nothing, and the workflows still do.
if [ -f "$HELPER" ] && ! bash "$HELPER" check-pin "$NEW_VERSION"; then
    print_error "No tag was created"
    exit 1
fi

# Confirm with user
echo ""
read -p "Create and push tag $NEW_VERSION? (y/N): " -n 1 -r
echo
if [[ ! $REPLY =~ ^[Yy]$ ]]; then
    print_info "Release cancelled"
    exit 0
fi

# Create annotated tag
git tag -a "$NEW_VERSION" -m "Release $NEW_VERSION

Changes in this release:
$RECENT_COMMITS"

print_status "Tag $NEW_VERSION created locally"

# Push tag
print_info "Pushing tag to origin..."
git push origin "$NEW_VERSION"

print_status "🚀 Tag $NEW_VERSION pushed successfully!"
print_info "GitHub Actions will now build and release automatically"
print_info "Monitor progress at: https://github.com/awslabs/ferret-scan/actions/workflows/release.yml"

echo ""
print_info "Release process initiated! The following will happen automatically:"
echo "  1. GitHub Actions will detect the new tag"
echo "  2. GoReleaser will build binaries for Linux, macOS, and Windows"
echo "  3. Release will be created with changelog"
echo "  4. Binaries will be attached to the release"
