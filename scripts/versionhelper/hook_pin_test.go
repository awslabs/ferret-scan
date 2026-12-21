// Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

package versionhelper_test

// The two scripts that create a release tag ask, before they create or push one, whether the commit
// names that version as the scanner the pre-commit hook installs (#1315).
//
// A hook pinned with `rev: vX.Y.Z` installs what .pre-commit-hooks.yaml names at that tag. Every
// workflow a release tag starts checks the file and publishes nothing when it names another
// version; by then the tag is public and its number is spent. Asked here, the answer costs nothing.
// Each case below is a repository whose hook file is committed, as this one's is; a repository with
// no hook file is every other test of this package, and nothing is asked of it.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// hookLine is the line of the hook file that pins a release.
func hookLine(version string) string {
	return "  additional_dependencies: ['ferret-scan==" + version + "']"
}

// pinHook commits a hook file with that dependency line. The commit calls for no release.
func (r *repo) pinHook(line string) {
	r.t.Helper()
	r.writeHook(line)
	r.git("add", ".pre-commit-hooks.yaml")
	r.git("commit", "-q", "-m", "chore(release): the release the hook installs")
}

// writeHook writes the hook file and commits nothing.
func (r *repo) writeHook(line string) {
	r.t.Helper()
	content := "- id: ferret-scan\n  entry: ferret-scan\n  language: python\n" + line + "\n"
	if err := os.WriteFile(filepath.Join(r.dir, ".pre-commit-hooks.yaml"), []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func wantTags(t *testing.T, r *repo, local, remote string) {
	t.Helper()
	if l, rem := r.tags(false), r.tags(true); l != local || rem != remote {
		t.Errorf("tags %q here and %q on the remote, want %q and %q", l, rem, local, remote)
	}
}

func TestCreateReleaseHoldsTheTagToTheHookPin(t *testing.T) {
	scriptPath(t)

	t.Run("a proposed version the hook file does not name", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.0.0"))
		r.commits("feat(scan): accept a new input")
		out, status := r.createRelease("", "y", nil)
		if status != 1 || proposed(out) != "v1.1.0" {
			t.Fatalf("exit %d, proposed %q, want exit 1 for v1.1.0\n%s", status, proposed(out), out)
		}
		for _, want := range []string{
			"at HEAD installs ferret-scan==1.0.0, not 1.1.0",
			"a hook pinned with rev: v1.1.0 would run scanner 1.0.0",
			"make set-release-version VERSION=1.1.0",
			"No tag was created",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("the output does not say %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "Create and push tag") {
			t.Errorf("the script asked before it refused:\n%s", out)
		}
		wantTags(t, r, "v1.0.0", "")

		// With the version written and committed, the same command tags and pushes.
		r.pinHook(hookLine("1.1.0"))
		if out, status := r.createRelease("", "y", nil); status != 0 {
			t.Fatalf("after the pin: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v1.1.0", "v1.1.0")
	})

	t.Run("a given version", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.1.0"))
		r.commits("fix(scan): correct a column")
		if out, status := r.createRelease("", "y", nil, "3.0.0"); status != 1 || !strings.Contains(out, "installs ferret-scan==1.1.0, not 3.0.0") {
			t.Errorf("3.0.0: exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0", "")
		if out, status := r.createRelease("", "y", nil, "v1.1.0"); status != 0 {
			t.Errorf("v1.1.0: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v1.1.0", "v1.1.0")
	})

	t.Run("a hook file that pins no release", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook("  additional_dependencies: ['ferret-scan']")
		r.commits("fix(scan): correct a column")
		out, status := r.createRelease("", "y", nil)
		if status != 1 || !strings.Contains(out, "does not pin the scanner to one release, so v1.0.1 cannot be released from it") || !strings.Contains(out, "No tag was created") {
			t.Errorf("exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0", "")
	})
}

func TestVersionHelperHoldsTheTagToTheHookPin(t *testing.T) {
	scriptPath(t)

	t.Run("bump", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.0.0"))
		r.commits("fix(scan): correct a column")
		out, status := r.helper(nil, "bump")
		if status != 1 || !strings.Contains(out, "installs ferret-scan==1.0.0, not 1.0.1") || !strings.Contains(out, "No tag was created") {
			t.Fatalf("exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0", "")
		r.pinHook(hookLine("1.0.1"))
		if out, status := r.helper(nil, "bump"); status != 0 {
			t.Fatalf("after the pin: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v1.0.1", "")
	})

	t.Run("release", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.0.0"))
		r.commits("feat(scan): accept a new input")
		if out, status := r.helper(nil, "release"); status != 1 || !strings.Contains(out, "not 1.1.0") {
			t.Fatalf("exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0", "")
		r.pinHook(hookLine("1.1.0"))
		if out, status := r.helper(nil, "release"); status != 0 {
			t.Fatalf("after the pin: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v1.1.0", "v1.1.0")
	})

	t.Run("tag", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.0.5"))
		if out, status := r.helper(nil, "tag", "v9.9.9"); status != 1 || !strings.Contains(out, "installs ferret-scan==1.0.5, not 9.9.9") {
			t.Errorf("v9.9.9: exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0", "")
		if out, status := r.helper(nil, "tag", "v1.0.5"); status != 0 {
			t.Errorf("v1.0.5: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v1.0.5", "")
	})

	// A tag made by hand did not pass through the script: asked again, of the tagged commit, when it
	// is pushed. The second tag is annotated and main has moved on from it.
	t.Run("push", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.0.0"))
		r.git("tag", "v2.0.0")
		out, status := r.helper(nil, "push", "v2.0.0")
		if status != 1 || !strings.Contains(out, "at refs/tags/v2.0.0 installs ferret-scan==1.0.0, not 2.0.0") || !strings.Contains(out, "The tag was not pushed") {
			t.Errorf("v2.0.0: exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v2.0.0", "")
		r.pinHook(hookLine("2.0.5"))
		r.git("tag", "-a", "-m", "by hand", "v2.0.5")
		r.pinHook(hookLine("2.0.6"))
		if out, status := r.helper(nil, "push", "v2.0.5"); status != 0 {
			t.Errorf("v2.0.5: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v2.0.0 v2.0.5", "v2.0.5")
	})

	// The tag names the commit, so the file is read from the commit: what the working tree says,
	// right or wrong, changes nothing.
	t.Run("the commit, not the working tree", func(t *testing.T) {
		r := newRepoWithRemote(t)
		r.pinHook(hookLine("1.0.0"))
		r.commits("fix(scan): correct a column")
		r.writeHook(hookLine("1.0.1"))
		if out, status := r.helper(nil, "bump"); status != 1 {
			t.Errorf("the working tree names 1.0.1 and HEAD 1.0.0: exit %d, want 1\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0", "")
		r.pinHook(hookLine("1.0.1"))
		r.writeHook(hookLine("0.0.9"))
		if out, status := r.helper(nil, "bump"); status != 0 {
			t.Errorf("HEAD names 1.0.1 and the working tree 0.0.9: exit %d\n%s", status, out)
		}
		wantTags(t, r, "v1.0.0 v1.0.1", "")
	})

	t.Run("check-pin", func(t *testing.T) {
		r := newRepo(t)
		// No hook file at HEAD: this repository publishes no hook, and nothing is asked.
		if out, status := r.helper(nil, "check-pin", "v7.7.7"); status != 0 || out != "" {
			t.Errorf("no hook file: exit %d, output %q, want 0 and nothing", status, out)
		}
		r.pinHook(hookLine("1.0.0"))
		for _, version := range []string{"v1.0.0", "1.0.0"} {
			if out, status := r.helper(nil, "check-pin", version); status != 0 || out != "" {
				t.Errorf("%s: exit %d, output %q, want 0 and nothing", version, status, out)
			}
		}
		for _, version := range []string{"v1.0.1", "v1.0", "v1.0.0-rc1", "v10.0.0"} {
			if out, status := r.helper(nil, "check-pin", version); status != 1 || !strings.Contains(out, "installs ferret-scan==1.0.0, not "+strings.TrimPrefix(version, "v")) {
				t.Errorf("%s: exit %d, want 1\n%s", version, status, out)
			}
		}
		if out, status := r.helper(nil, "check-pin"); status != 1 || !strings.Contains(out, "check-pin <version>") {
			t.Errorf("no version: exit %d, want 1 and the usage\n%s", status, out)
		}

		// A copy of the helper with no hook-version.sh beside it cannot read the file: the answer is
		// no, for the version the file does name as for any other.
		real, err := os.ReadFile(r.script)
		if err != nil {
			t.Fatal(err)
		}
		r.script = filepath.Join(t.TempDir(), "version-helper.sh")
		if err := os.WriteFile(r.script, real, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, status := r.helper(nil, "check-pin", "v1.0.0"); status != 1 || !strings.Contains(out, "Cannot find") || !strings.Contains(out, "hook-version.sh") {
			t.Errorf("no hook-version.sh beside the helper: exit %d, want 1\n%s", status, out)
		}
	})
}
